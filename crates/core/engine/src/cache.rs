// SPDX-License-Identifier: AGPL-3.0-only

//! A proxy repository's cache: what it fetched from its upstream, by
//! the path asked for. Files (immutable artifacts) are kept until they
//! are evicted, by hand or for the size limit, unless pinned; metadata
//! (documents that change upstream) is fetched again when it is older
//! than the repository's time for it, and kept while the upstream is
//! not there. A miss records that the upstream had nothing there, for
//! the same time; it never replaces a pinned file or document (of the
//! same upstream), which stays while the upstream has it no more. A
//! miss is never pinned. Garbage collection keeps every blob a row
//! names.
//!
//! Each row records the fetch it came from: its place in order
//! ([`Engine::next_seq`], taken before it is sent) and the repository's
//! upstream generation then. A fetch's answer is kept only while that
//! generation is the repository's, and only over a row from an earlier
//! fetch: the later-sent answer wins, whichever lands first.

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use pkgpod_base::{Digest, now};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;

use crate::{Engine, Error, Result};

/// When rows were served, by repository and path, since that was last
/// written: written together every few seconds, not a write for each
/// hit (which would queue behind any long write).
pub(crate) struct Used {
    at: HashMap<(String, String), i64>,
    written: i64,
}

impl Used {
    pub(crate) fn new() -> Used {
        Used {
            at: HashMap::new(),
            written: now(),
        }
    }
}

/// Seconds between writes of when rows were used.
const USED_EVERY: i64 = 10;
/// Rows kept waiting at most.
const USED_MAX: usize = 10_000;

/// Writes when rows were used (never back to an earlier time).
fn write_used(tx: &rusqlite::Transaction, due: &HashMap<(String, String), i64>) -> Result<()> {
    let mut st = tx.prepare_cached(
        "UPDATE cache SET used = ?3
         WHERE repo = (SELECT id FROM repos WHERE name = ?1) AND path = ?2 AND used < ?3",
    )?;
    for ((repo, path), t) in due {
        st.execute(params![repo, path, t])?;
    }
    Ok(())
}

/// What a cache row holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CacheKind {
    File,
    Meta,
    Miss,
}

impl CacheKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            CacheKind::File => "file",
            CacheKind::Meta => "meta",
            CacheKind::Miss => "miss",
        }
    }

    pub fn parse(s: &str) -> CacheKind {
        match s {
            "file" => CacheKind::File,
            "meta" => CacheKind::Meta,
            _ => CacheKind::Miss,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CacheRow {
    pub path: String,
    pub kind: CacheKind,
    /// None for a miss.
    pub sha256: Option<Digest>,
    pub size: u64,
    pub content_type: String,
    /// The upstream's validators, for asking again.
    pub etag: String,
    pub last_modified: String,
    /// When it was fetched, or found the same upstream.
    pub fetched: i64,
    /// When it was last served.
    pub used: i64,
    pub pinned: bool,
    /// What it is a file of (package, version), for statistics.
    pub name: String,
    pub version: String,
}

const COLS: &str = "path, kind, sha256, size, content_type, etag, last_modified, fetched, used, pinned, name, version";

/// A row with the fetch it came from: a dump's, taken in again.
#[derive(Debug, Clone)]
pub struct Stamped {
    pub row: CacheRow,
    /// Its fetch's place in order.
    pub seq: i64,
    /// The repository's upstream generation the fetch was sent under.
    pub upstream_gen: i64,
}

/// What came of keeping a fetch's answer ([`Engine::cache_commit`]) or
/// renewing a row ([`Engine::cache_renew`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Commit {
    /// Written.
    Kept,
    /// Nothing written: the repository's upstream changed since the
    /// fetch was sent, or the repository is gone.
    Stale,
    /// Nothing written: a row from a later fetch is there, a pinned
    /// file or document where a miss would go, or other bytes at a path
    /// that names its content; for a renewal, also a row other than the
    /// one the upstream found unchanged.
    Newer,
}

/// Why a commit wrote nothing (its transaction is rolled back).
enum Refused {
    Not(Commit),
    Db(rusqlite::Error),
}

impl From<rusqlite::Error> for Refused {
    fn from(e: rusqlite::Error) -> Refused {
        Refused::Db(e)
    }
}

/// Microseconds since the epoch.
fn micros() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() as i64)
}

/// Whether `upstream_gen` is repository `repo`'s now.
fn live(tx: &Transaction, repo: i64, upstream_gen: i64) -> rusqlite::Result<bool> {
    let now: Option<i64> = tx
        .query_row(
            "SELECT upstream_gen FROM repos WHERE id = ?1",
            [repo],
            |r| r.get(0),
        )
        .optional()?;
    Ok(now == Some(upstream_gen))
}

/// Writes `r` as fetch `seq`'s under `upstream_gen` (a pin stays, but
/// for a miss), over a row from an earlier fetch or an earlier upstream
/// only, a miss never over a pinned row of the same upstream
/// ([`KEEP_PINNED`]); `derived` (a row the fetch's answer names by its
/// content, as an OCI manifest's digest) also never over other bytes.
/// How many rows were written.
fn upsert(
    tx: &Transaction,
    repo: i64,
    upstream_gen: i64,
    seq: i64,
    r: &CacheRow,
    derived: bool,
) -> rusqlite::Result<usize> {
    let same = if derived {
        "AND (cache.sha256 IS NULL OR cache.sha256 = excluded.sha256)"
    } else {
        ""
    };
    tx.prepare_cached(&format!(
        "INSERT INTO cache (repo, path, kind, sha256, size, content_type, etag, last_modified,
           fetched, used, pinned, name, version, seq, gen)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11, ?12, ?13, ?14)
         ON CONFLICT(repo, path) DO UPDATE SET kind = excluded.kind, sha256 = excluded.sha256,
           size = excluded.size, content_type = excluded.content_type, etag = excluded.etag,
           last_modified = excluded.last_modified, fetched = excluded.fetched,
           used = excluded.used, {UNPIN_MISS}, name = excluded.name,
           version = excluded.version, seq = excluded.seq, gen = excluded.gen
         WHERE (cache.gen < excluded.gen OR (cache.seq < excluded.seq {same}))
           AND {KEEP_PINNED}"
    ))?
    .execute(params![
        repo,
        r.path,
        r.kind.as_str(),
        r.sha256,
        r.size as i64,
        r.content_type,
        r.etag,
        r.last_modified,
        r.fetched,
        r.used,
        r.name,
        r.version,
        seq,
        upstream_gen
    ])
}

/// Where an upsert's row (`excluded`) would replace `cache`: not a miss
/// over a pinned file or document of the same upstream, which the
/// upstream dropped and which is kept all the same.
const KEEP_PINNED: &str = "NOT (excluded.kind = 'miss' AND cache.pinned = 1
           AND cache.kind != 'miss' AND cache.gen = excluded.gen)";

/// An upsert's pin: the row's stays, but a miss is never pinned (one of
/// a new upstream over a pinned row of the one before).
const UNPIN_MISS: &str = "pinned = (cache.pinned AND excluded.kind != 'miss')";

fn row(r: &rusqlite::Row) -> rusqlite::Result<CacheRow> {
    Ok(CacheRow {
        path: r.get(0)?,
        kind: CacheKind::parse(&r.get::<_, String>(1)?),
        sha256: r.get(2)?,
        size: r.get::<_, i64>(3)? as u64,
        content_type: r.get(4)?,
        etag: r.get(5)?,
        last_modified: r.get(6)?,
        fetched: r.get(7)?,
        used: r.get(8)?,
        pinned: r.get::<_, i64>(9)? != 0,
        name: r.get(10)?,
        version: r.get(11)?,
    })
}

impl Engine {
    /// The id alone: a lookup on every hit, so not the whole row.
    fn repo_id(&self, repo: &str) -> Result<i64> {
        self.db()
            .read(|c| {
                c.prepare_cached("SELECT id FROM repos WHERE name = ?1")?
                    .query_row([repo], |r| r.get(0))
                    .optional()
            })?
            .ok_or_else(|| Error::NotFound(format!("no repository {repo}")))
    }

    pub fn cache_get(&self, repo: &str, path: &str) -> Result<Option<CacheRow>> {
        let id = self.repo_id(repo)?;
        Ok(self.db().read(|c| {
            c.query_row(
                &format!("SELECT {COLS} FROM cache WHERE repo = ?1 AND path = ?2"),
                params![id, path],
                row,
            )
            .optional()
        })?)
    }

    /// What repository `repo` keeps at `path` from its upstream now: a
    /// row fetched from an earlier one (of an older upstream generation)
    /// is none.
    pub fn cache_row(&self, repo: i64, path: &str) -> Result<Option<CacheRow>> {
        Ok(self.db().read(|c| {
            c.query_row(
                &format!(
                    "SELECT {COLS} FROM cache WHERE repo = ?1 AND path = ?2
                     AND gen = (SELECT upstream_gen FROM repos WHERE id = ?1)"
                ),
                params![repo, path],
                row,
            )
            .optional()
        })?)
    }

    /// What repository `repo` (by id) keeps from its upstream now under
    /// `prefix` (a path ending in '/'), each row's path, kind and blob,
    /// by path: what a row holds, not when it was used or fetched. A row
    /// of an older upstream generation is none.
    pub fn cache_held_under(
        &self,
        repo: i64,
        prefix: &str,
    ) -> Result<Vec<(String, CacheKind, Option<Digest>)>> {
        // Every path that starts with `prefix` sorts from it to the
        // prefix with its last '/' one character on (a range the
        // primary key reads in order).
        let end = match prefix.strip_suffix('/') {
            Some(p) => format!("{p}0"),
            None => return Err(Error::Invalid(format!("{prefix:?} ends in no '/'"))),
        };
        Ok(self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT path, kind, sha256 FROM cache
                 WHERE repo = ?1 AND path >= ?2 AND path < ?3
                   AND gen = (SELECT upstream_gen FROM repos WHERE id = ?1)
                 ORDER BY path",
            )?;
            st.query_map(params![repo, prefix, end], |r| {
                Ok((
                    r.get(0)?,
                    CacheKind::parse(&r.get::<_, String>(1)?),
                    r.get(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }

    /// The latest place in order of any row kept: fetches sent after are
    /// placed after it.
    pub fn cache_last_seq(&self) -> Result<i64> {
        Ok(self
            .db()
            .read(|c| c.query_row("SELECT ifnull(max(seq), 0) FROM cache", [], |r| r.get(0)))?)
    }

    /// A place in order for a fetch about to be sent: after every one
    /// given before, in this process and (by the rows kept) before it,
    /// even when the clock went back. Microseconds since the epoch while
    /// the clock goes forward.
    pub fn next_seq(&self) -> i64 {
        let now = micros();
        let mut last = self.seq.load(Ordering::Acquire);
        loop {
            let next = (last + 1).max(now);
            match self
                .seq
                .compare_exchange_weak(last, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next,
                Err(other) => last = other,
            }
        }
    }

    /// Records what was fetched (a pin stays, but for a miss), as the
    /// latest fetch under the repository's upstream now, whatever is
    /// there, but for a miss over a pinned row (`KEEP_PINNED`).
    pub fn cache_put(&self, repo: &str, r: &CacheRow) -> Result<()> {
        let id = self.repo_id(repo)?;
        let seq = self.next_seq();
        self.db().write(|tx| {
            tx.execute(
                &format!(
                    "INSERT INTO cache (repo, path, kind, sha256, size, content_type, etag,
                       last_modified, fetched, used, pinned, name, version, seq, gen)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11, ?12, ?13,
                       (SELECT upstream_gen FROM repos WHERE id = ?1))
                     ON CONFLICT(repo, path) DO UPDATE SET kind = excluded.kind,
                       sha256 = excluded.sha256, size = excluded.size,
                       content_type = excluded.content_type, etag = excluded.etag,
                       last_modified = excluded.last_modified, fetched = excluded.fetched,
                       used = excluded.used, {UNPIN_MISS}, name = excluded.name,
                       version = excluded.version, seq = excluded.seq, gen = excluded.gen
                     WHERE {KEEP_PINNED}"
                ),
                params![
                    id,
                    r.path,
                    r.kind.as_str(),
                    r.sha256,
                    r.size as i64,
                    r.content_type,
                    r.etag,
                    r.last_modified,
                    r.fetched,
                    r.used,
                    r.name,
                    r.version,
                    seq
                ],
            )
        })?;
        Ok(())
    }

    /// Keeps what fetch `seq` of repository `repo` brought, sent while
    /// its upstream generation was `upstream_gen`: `row`, and in the same
    /// transaction the rows `also` its answer names by their content (an
    /// OCI tag's manifest at its digest). All or nothing: nothing when the
    /// upstream changed since ([`Commit::Stale`]), or when a later fetch's
    /// row is at `row`'s path, a pinned file or document where `row` is a
    /// miss, or other bytes at one of `also`'s ([`Commit::Newer`]). A row
    /// of `also` a later fetch already kept, with the same bytes, stays as
    /// it is. A pin stays, but for a miss.
    pub fn cache_commit(
        &self,
        repo: i64,
        upstream_gen: i64,
        seq: i64,
        row: &CacheRow,
        also: &[CacheRow],
    ) -> Result<Commit> {
        self.writable_id(repo)?;
        let done = self.db().write(|tx| {
            if !live(tx, repo, upstream_gen)? {
                return Err(Refused::Not(Commit::Stale));
            }
            if upsert(tx, repo, upstream_gen, seq, row, false)? == 0 {
                return Err(Refused::Not(Commit::Newer));
            }
            for d in also {
                if upsert(tx, repo, upstream_gen, seq, d, true)? == 0 {
                    let there: Option<Digest> = tx.query_row(
                        "SELECT sha256 FROM cache WHERE repo = ?1 AND path = ?2",
                        params![repo, d.path],
                        |r| r.get(0),
                    )?;
                    if there.is_some() && there != d.sha256 {
                        return Err(Refused::Not(Commit::Newer));
                    }
                }
            }
            Ok(Commit::Kept)
        });
        match done {
            Ok(c) => {
                // A fetch sent after is later, whoever gave this one.
                self.seq.fetch_max(seq, Ordering::AcqRel);
                Ok(c)
            }
            Err(Refused::Not(c)) => Ok(c),
            Err(Refused::Db(e)) => Err(e.into()),
        }
    }

    /// The upstream found the row at `path` unchanged (a 304) for fetch
    /// `seq`, sent under `upstream_gen`: fresh again from `fetched`, if
    /// the row is the one that fetch validated (its bytes `validated`),
    /// of that upstream generation and from an earlier fetch.
    pub fn cache_renew(
        &self,
        repo: i64,
        upstream_gen: i64,
        seq: i64,
        path: &str,
        validated: Option<&Digest>,
        fetched: i64,
    ) -> Result<Commit> {
        let done = self.db().write(|tx| {
            if !live(tx, repo, upstream_gen)? {
                return Ok(Commit::Stale);
            }
            let n = tx.execute(
                "UPDATE cache SET fetched = ?6, seq = ?4
                 WHERE repo = ?1 AND path = ?2 AND gen = ?3 AND seq < ?4 AND sha256 IS ?5",
                params![repo, path, upstream_gen, seq, validated, fetched],
            )?;
            Ok::<_, rusqlite::Error>(if n == 0 { Commit::Newer } else { Commit::Kept })
        })?;
        if done == Commit::Kept {
            self.seq.fetch_max(seq, Ordering::AcqRel);
        }
        Ok(done)
    }

    /// Puts rows back as they were (a pin, when they were used and the
    /// fetch they came from included), over any of the same paths: a
    /// dump's, taken in again. Fetches sent after are later.
    pub fn cache_restore(&self, repo: &str, rows: &[Stamped]) -> Result<()> {
        let id = self.repo_id(repo)?;
        self.db().write(|tx| {
            let mut st = tx.prepare_cached(
                "INSERT OR REPLACE INTO cache (repo, path, kind, sha256, size, content_type, etag,
                   last_modified, fetched, used, pinned, name, version, seq, gen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            )?;
            for Stamped {
                row: r,
                seq,
                upstream_gen,
            } in rows
            {
                st.execute(params![
                    id,
                    r.path,
                    r.kind.as_str(),
                    r.sha256,
                    r.size as i64,
                    r.content_type,
                    r.etag,
                    r.last_modified,
                    r.fetched,
                    r.used,
                    r.pinned,
                    r.name,
                    r.version,
                    seq,
                    upstream_gen
                ])?;
            }
            Ok::<_, rusqlite::Error>(())
        })?;
        if let Some(last) = rows.iter().map(|s| s.seq).max() {
            self.seq.fetch_max(last, Ordering::AcqRel);
        }
        Ok(())
    }

    /// Found the same upstream: fresh again.
    pub fn cache_fresh(&self, repo: &str, path: &str) -> Result<()> {
        let id = self.repo_id(repo)?;
        self.db().write(|tx| {
            tx.execute(
                "UPDATE cache SET fetched = ?3 WHERE repo = ?1 AND path = ?2",
                params![id, path, now()],
            )
        })?;
        Ok(())
    }

    /// Notes that a row was served; written with others later.
    pub fn cache_used(&self, repo: &str, path: &str) -> Result<()> {
        let t = now();
        let due = {
            let mut u = self.used.lock().unwrap_or_else(|e| e.into_inner());
            u.at.insert((repo.to_string(), path.to_string()), t);
            // Sooner when many wait, but once a second at most: a busy
            // writer gives them all back each time.
            let many = u.at.len() >= USED_MAX && t > u.written;
            if t - u.written < USED_EVERY && !many {
                return Ok(());
            }
            u.written = t;
            std::mem::take(&mut u.at)
        };
        // Not behind another write either (a sync's, a collection's):
        // then they wait for the next time.
        if self
            .db()
            .try_write(|tx| write_used(tx, &due))
            .transpose()?
            .is_none()
        {
            let mut u = self.used.lock().unwrap_or_else(|e| e.into_inner());
            for (k, t) in due {
                let at = u.at.entry(k).or_insert(t);
                *at = (*at).max(t);
            }
        }
        Ok(())
    }

    /// Writes when rows were used now, before they are read in that
    /// order.
    fn flush_used(&self) -> Result<()> {
        let due = {
            let mut u = self.used.lock().unwrap_or_else(|e| e.into_inner());
            u.written = now();
            std::mem::take(&mut u.at)
        };
        if !due.is_empty() {
            self.db().write(|tx| write_used(tx, &due))?;
        }
        Ok(())
    }

    /// Rows whose path starts with `prefix`, newest use first.
    pub fn cache_list(&self, repo: &str, prefix: &str, limit: usize) -> Result<Vec<CacheRow>> {
        self.flush_used()?;
        let id = self.repo_id(repo)?;
        let like = format!(
            "{}%",
            prefix
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        Ok(self.db().read(|c| {
            let mut st = c.prepare(&format!(
                "SELECT {COLS} FROM cache WHERE repo = ?1 AND path LIKE ?2 ESCAPE '\\'
                 ORDER BY used DESC, path LIMIT ?3"
            ))?;
            st.query_map(params![id, like, limit as i64], row)?
                .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }

    /// Lane l (P12a): page `page` (from 1; past the last, the last) of
    /// `per` of the packages repository `repo` keeps files of: a package
    /// by its name, a file of none by its path, the most recently used
    /// first; of the files whose name or path holds `q` (ASCII letters
    /// in either case; all where empty). Returns those files of the
    /// page's packages, the newest use first, how many packages there
    /// are in all, and the page read; counted and read in one snapshot.
    pub fn cache_page(
        &self,
        repo: &str,
        q: &str,
        page: usize,
        per: usize,
    ) -> Result<(Vec<CacheRow>, usize, usize)> {
        self.flush_used()?;
        let id = self.repo_id(repo)?;
        let q = q.trim().to_ascii_lowercase();
        let per = per.max(1);
        // A file's package, or itself.
        const KEY: &str = "CASE name WHEN '' THEN path ELSE name END";
        const WHERE: &str = "repo = ?1 AND kind = 'file'
            AND (?2 = '' OR instr(lower(name), ?2) > 0 OR instr(lower(path), ?2) > 0)";
        Ok(self.db().read(|c| {
            let tx = c.unchecked_transaction()?;
            let total: i64 = tx.query_row(
                &format!("SELECT COUNT(DISTINCT {KEY}) FROM cache WHERE {WHERE}"),
                params![id, q],
                |r| r.get(0),
            )?;
            let total = total.max(0) as usize;
            let page = page.clamp(1, total.div_ceil(per).max(1));
            let mut st = tx.prepare(&format!(
                "SELECT {KEY} AS k FROM cache WHERE {WHERE}
                 GROUP BY k ORDER BY MAX(used) DESC, k LIMIT ?3 OFFSET ?4"
            ))?;
            let keys = st
                .query_map(params![id, q, per as i64, ((page - 1) * per) as i64], |r| {
                    r.get::<_, String>(0)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let keys = serde_json::json!(keys).to_string();
            let mut st = tx.prepare(&format!(
                "SELECT {COLS} FROM cache WHERE {WHERE}
                   AND {KEY} IN (SELECT value FROM json_each(?3))
                 ORDER BY used DESC, path"
            ))?;
            let rows = st
                .query_map(params![id, q, keys], row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, rusqlite::Error>((rows, total, page))
        })?)
    }

    /// Pins or unpins files, with the other files of their package
    /// version (a Go module's .info and .mod with its .zip); returns how
    /// many there were.
    pub fn cache_pin(&self, repo: &str, paths: &[String], pinned: bool) -> Result<usize> {
        let id = self.repo_id(repo)?;
        Ok(self.db().write(|tx| {
            let mut n = 0;
            let mut st = tx.prepare_cached(
                "UPDATE cache SET pinned = ?3 WHERE repo = ?1 AND kind = 'file' AND (path = ?2
                   OR (version != '' AND (name, version) =
                       (SELECT name, version FROM cache WHERE repo = ?1 AND path = ?2)))",
            )?;
            for p in paths {
                n += st.execute(params![id, p, pinned as i64])?;
            }
            Ok::<_, rusqlite::Error>(n)
        })?)
    }

    /// Pins or unpins the files and metadata at `paths` alone (a pinned
    /// tag the upstream no longer has stays a tag), for a format that
    /// names every row a pin reaches itself (an OCI tag: the tag, which
    /// records the pin, its manifest and layers); returns how many there
    /// were.
    pub fn cache_pin_exact(&self, repo: &str, paths: &[String], pinned: bool) -> Result<usize> {
        let id = self.repo_id(repo)?;
        Ok(self.db().write(|tx| {
            let mut n = 0;
            let mut st = tx.prepare_cached(
                "UPDATE cache SET pinned = ?3
                 WHERE repo = ?1 AND path = ?2 AND kind IN ('file', 'meta')",
            )?;
            for p in paths {
                n += st.execute(params![id, p, pinned as i64])?;
            }
            Ok::<_, rusqlite::Error>(n)
        })?)
    }

    /// The paths of the rows pinned.
    pub fn cache_pinned(&self, repo: &str) -> Result<Vec<String>> {
        let id = self.repo_id(repo)?;
        Ok(self.db().read(|c| {
            let mut st = c.prepare("SELECT path FROM cache WHERE repo = ?1 AND pinned = 1")?;
            st.query_map(params![id], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()
        })?)
    }

    /// Forgets rows (their blobs go at the next garbage collection);
    /// returns how many there were.
    pub fn cache_evict(&self, repo: &str, paths: &[String]) -> Result<usize> {
        let id = self.repo_id(repo)?;
        Ok(self.db().write(|tx| {
            let mut n = 0;
            let mut st = tx.prepare_cached("DELETE FROM cache WHERE repo = ?1 AND path = ?2")?;
            for p in paths {
                n += st.execute(params![id, p])?;
            }
            Ok::<_, rusqlite::Error>(n)
        })?)
    }

    /// Forgets every row of the proxies on storage `storage` that names
    /// blob `sha256`, found damaged or missing there by a check (a pin
    /// goes with its row): the next request for one fetches it again.
    /// Its file stays: the check marked it damaged, or it is of another
    /// size, so the fetch writes it anew; the next garbage collection
    /// removes it unless a version names it by then (an upload of the
    /// same file, which writes it anew too). Removed here, it could be
    /// the good one such an upload just put in its place. The rows
    /// forgotten: their repository and path. Refused, nothing done, when
    /// the storage is offline or its directory holds its mark no more
    /// (its disk gone: every blob of it would seem missing).
    pub fn cache_forget_blob(
        &self,
        storage: &str,
        sha256: &Digest,
    ) -> Result<Vec<(String, String)>> {
        self.storage_writable(storage)?;
        if let Some(lost) = self
            .marks_lost()?
            .into_iter()
            .find(|o| o.storage == storage)
        {
            return Err(Error::Offline(format!(
                "storage {storage}'s directory holds its mark no more: {}",
                lost.why
            )));
        }
        Ok(self.db().write(|tx| {
            let rows: Vec<(i64, String, String)> = {
                let mut st = tx.prepare(
                    "SELECT c.repo, r.name, c.path FROM cache c JOIN repos r ON r.id = c.repo
                     WHERE r.storage = ?1 AND r.kind = 'proxy' AND c.sha256 = ?2
                     ORDER BY r.name, c.path",
                )?;
                st.query_map(params![storage, sha256], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            };
            let mut st = tx.prepare_cached("DELETE FROM cache WHERE repo = ?1 AND path = ?2")?;
            for (repo, _, path) in &rows {
                st.execute(params![repo, path])?;
            }
            Ok::<_, rusqlite::Error>(rows.into_iter().map(|(_, n, p)| (n, p)).collect())
        })?)
    }

    /// Every proxy's cached files: how many, their bytes, and when one
    /// was last served (0: never), by name.
    pub fn cache_counts(&self) -> Result<std::collections::HashMap<String, (u64, u64, i64)>> {
        let mut v = self.db().read(|c| {
            let mut st = c.prepare(
                "SELECT r.name, COUNT(*), COALESCE(SUM(c.size), 0), COALESCE(MAX(c.used), 0)
                 FROM cache c JOIN repos r ON r.id = c.repo WHERE c.kind = 'file' GROUP BY r.id",
            )?;
            let v = st
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        (
                            r.get::<_, i64>(1)? as u64,
                            r.get::<_, i64>(2)? as u64,
                            r.get::<_, i64>(3)?,
                        ),
                    ))
                })?
                .collect::<rusqlite::Result<std::collections::HashMap<_, _>>>()?;
            Ok::<_, rusqlite::Error>(v)
        })?;
        // Uses not written yet count too.
        let u = self.used.lock().unwrap_or_else(|e| e.into_inner());
        for ((repo, _), t) in &u.at {
            if let Some(e) = v.get_mut(repo) {
                e.2 = e.2.max(*t);
            }
        }
        Ok(v)
    }

    /// Bytes of files and of everything cached.
    pub fn cache_size(&self, repo: &str) -> Result<(u64, u64)> {
        let id = self.repo_id(repo)?;
        Ok(self.db().read(|c| {
            c.query_row(
                "SELECT COALESCE(SUM(CASE WHEN kind = 'file' THEN size END), 0), COALESCE(SUM(size), 0)
                 FROM cache WHERE repo = ?1",
                [id],
                |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
            )
        })?)
    }

    /// Evicts the least recently used unpinned files until the files
    /// take at most `max` bytes; returns the paths evicted.
    pub fn cache_shrink(&self, repo: &str, max: u64) -> Result<Vec<String>> {
        let (files, _) = self.cache_size(repo)?;
        if files <= max {
            return Ok(Vec::new());
        }
        self.flush_used()?;
        let id = self.repo_id(repo)?;
        let mut over = files - max;
        let rows: Vec<(String, u64)> = self.db().read(|c| {
            let mut st = c.prepare(
                "SELECT path, size FROM cache WHERE repo = ?1 AND kind = 'file' AND pinned = 0
                 ORDER BY used, fetched",
            )?;
            st.query_map([id], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })?;
        let mut gone = Vec::new();
        for (p, size) in rows {
            if over == 0 {
                break;
            }
            gone.push(p);
            over = over.saturating_sub(size);
        }
        self.cache_evict(repo, &gone)?;
        Ok(gone)
    }

    /// Every blob proxy caches name (kept by garbage collection).
    pub(crate) fn cache_blobs(&self, repo_id: i64) -> Result<Vec<Digest>> {
        Ok(self.db().read(|c| {
            let mut st =
                c.prepare("SELECT sha256 FROM cache WHERE repo = ?1 AND sha256 IS NOT NULL")?;
            st.query_map([repo_id], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }
}
