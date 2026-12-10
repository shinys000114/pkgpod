// SPDX-License-Identifier: AGPL-3.0-only

//! Retention and garbage collection.
//!
//! What stays: every version retention keeps (a versioned mirror's
//! too), the trees they reach (state and served), the blobs those name,
//! and what formats say those blobs reference; the blobs of files'
//! versions ([`crate::history`]); the blobs held changes put (and what
//! those reference, [`crate::held`]), redacted blobs
//! ([`crate::state`]), and those of the changes the publish gate is
//! checking ([`crate::gate`]), whatever the grace period. A mirror's
//! received tree is no part of it: only the store is swept, and a blob
//! linked from a tree loses only its store's name, and mirrors' rows of
//! it in [`crate::seen`].
//! Objects and blobs younger than the grace period stay too (a blob's
//! time as [`Store::time`] tells, a linked one's too), since a computed
//! plan may name them before it is applied.
//!
//! Commits go on while a collection runs. It marks what stays without
//! the lock commits hold, then removes in short rounds, each holding it
//! (exclusively) after marking the versions committed meanwhile:
//! version ids are given in the order versions are committed, so those
//! are the ones past the last it marked. A proxy's cache rows are written
//! without that lock: they are read again before each round of blobs,
//! and a blob cached after that is kept by its time (stored, or touched
//! when stored again, as it is fetched).
//!
//! One collection removes at a time: another (the daily one, one asked
//! for) waits for it to end, then runs. A dry run, which removes
//! nothing, does not wait.

use std::collections::{HashMap, HashSet};
use std::sync::RwLockWriteGuard;
use std::time::{Duration, SystemTime};

use pkgpod_base::store::Store;
use pkgpod_base::{Digest, now};
use rusqlite::OptionalExtension;
use serde::Serialize;

use crate::tree::Entry;
use crate::{Engine, Error, Kind, RepoInfo, Result};

/// The longest grace period taken: ten years.
pub const MAX_GRACE: Duration = Duration::from_secs(87_600 * 3600);

/// The grace period a collection takes unless told another: a day, the
/// daily collection's and `pkgpod gc`'s. A blob uploaded that nothing
/// names yet is kept that long.
pub const GRACE: Duration = Duration::from_secs(24 * 3600);

/// Tree objects or blobs a round removes at most: commits wait for it.
const ROUND: usize = 256;

#[derive(Debug, Default, Clone, Serialize)]
pub struct GcReport {
    pub versions: usize,
    pub objects: usize,
    pub blobs: usize,
    pub bytes: u64,
    pub dry_run: bool,
}

/// What a collection keeps, by storage: the tree objects reached (a
/// directory two repositories on different storages share is one
/// object, but each storage keeps its own copies of the blobs under it,
/// so each walks it) and the blobs named.
#[derive(Default)]
struct Marks {
    objects: HashMap<String, HashSet<Digest>>,
    blobs: HashMap<String, HashSet<Digest>>,
    /// The id of the last version marked.
    last: i64,
    /// Repositories by id, read again when a version is of one not here.
    repos: HashMap<i64, RepoInfo>,
}

impl Marks {
    fn keeps_object(&self, d: &Digest) -> bool {
        self.objects.values().any(|s| s.contains(d))
    }

    /// A blob any storage keeps stays in every one: two storages may be
    /// one directory (a link or mount made after they were set), and a
    /// copy kept for nothing costs only space.
    fn keeps_blob(&self, d: &Digest) -> bool {
        self.blobs.values().any(|s| s.contains(d))
    }
}

impl Engine {
    /// Collects garbage, once any other collection that removes has
    /// ended; with `dry_run` only counts it, at once.
    pub fn gc(&self, grace: Duration, dry_run: bool) -> Result<GcReport> {
        self.gc_with(grace, dry_run, &mut |_| {})
    }

    /// [`Engine::gc`], calling `between` before each round takes the
    /// lock, with what the round may remove: tests commit there.
    #[doc(hidden)]
    pub fn gc_with(
        &self,
        grace: Duration,
        dry_run: bool,
        between: &mut dyn FnMut(&[Digest]),
    ) -> Result<GcReport> {
        if grace > MAX_GRACE {
            return Err(Error::Invalid(format!(
                "a grace period is at most {} hours",
                MAX_GRACE.as_secs() / 3600
            )));
        }
        // Another collection that removes ends first.
        let _one = (!dry_run).then(|| self.collecting.lock().unwrap_or_else(|e| e.into_inner()));
        // What is written, or stored again, after the collection starts
        // is younger than these.
        let cutoff = now() - grace.as_secs() as i64;
        let young = SystemTime::now() - grace;
        let mut rep = GcReport {
            dry_run,
            ..Default::default()
        };
        // A dry run leaves retention's versions in place but counts them,
        // and what only they keep. A repository on a storage found
        // offline keeps them: nothing is written there. A mirror's (one
        // that keeps versions, or kept them until it was told not to)
        // go as a hosted repository's.
        let mut pruned: HashSet<i64> = HashSet::new();
        for r in self.repos()?.iter().filter(|r| {
            (r.kind.versioned() || r.kind == Kind::Mirror) && self.offline(&r.storage).is_none()
        }) {
            if dry_run {
                pruned.extend(self.prunable(r)?);
            } else {
                rep.versions += self.prune(r)?;
            }
        }
        rep.versions += pruned.len();
        // Everything is marked before anything is removed: a version
        // that cannot be read whole stops the collection first.
        let mut m = Marks::default();
        self.mark_versions(&mut m, &pruned)?;
        self.mark_cache(&mut m)?;
        self.mark_history(&mut m)?;
        self.mark_held(&mut m)?;

        let old: Vec<Digest> = self.db().read(|c| {
            let mut st = c.prepare("SELECT id FROM objects WHERE created <= ?1")?;
            let v = st
                .query_map([cutoff], |r| r.get::<_, Digest>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, rusqlite::Error>(v)
        })?;
        let old: Vec<Digest> = old.into_iter().filter(|d| !m.keeps_object(d)).collect();
        for round in old.chunks(ROUND) {
            let _g = self.round(&mut m, &pruned, dry_run, between, round)?;
            let dead: Vec<Digest> = round
                .iter()
                .filter(|d| !m.keeps_object(d))
                .copied()
                .collect();
            if dry_run {
                rep.objects += dead.len();
                continue;
            }
            rep.objects += self.db().write(|tx| {
                // Not one written again since it was listed (a plan
                // computed meanwhile names it).
                let mut st =
                    tx.prepare_cached("DELETE FROM objects WHERE id = ?1 AND created <= ?2")?;
                let mut n = 0;
                for d in &dead {
                    n += st.execute(rusqlite::params![d, cutoff])?;
                }
                Ok::<_, rusqlite::Error>(n)
            })?;
            self.objects().forget(&dead);
        }

        let mut swept = HashSet::new();
        for (name, path) in self.storages()? {
            // A storage found offline is not swept: its directory is
            // not its own (an empty mount point, another server's
            // storage).
            if self.offline(&name).is_some() {
                continue;
            }
            let store = Store::new(path.join("store"));
            // The same directory under two names is swept once.
            if let Ok(md) = std::fs::metadata(store.root()) {
                use std::os::unix::fs::MetadataExt;
                if !swept.insert((md.dev(), md.ino())) {
                    continue;
                }
            }
            let old: Vec<Digest> = store
                .list()?
                .into_iter()
                .filter(|(d, t)| *t < young && !m.keeps_blob(d))
                .map(|(d, _)| d)
                .collect();
            for round in old.chunks(ROUND) {
                self.mark_cache(&mut m)?;
                let _g = self.round(&mut m, &pruned, dry_run, between, round)?;
                if self.offline(&name).is_some() {
                    break;
                }
                let mut removed = Vec::new();
                for d in round {
                    if m.keeps_blob(d) {
                        continue;
                    }
                    // Stored again since the listing (an upload of the
                    // same bytes, a proxy's fetch, which takes no lock),
                    // or kept to be named: not garbage until the grace
                    // period is over.
                    let Ok(md) = std::fs::metadata(store.path(d)) else {
                        continue;
                    };
                    if store.time(d).is_some_and(|t| t >= young) {
                        continue;
                    }
                    rep.blobs += 1;
                    rep.bytes += md.len();
                    if !dry_run {
                        store.remove(d)?;
                        removed.push(*d);
                    }
                }
                // No kept version names them: a mirror's rows of them
                // answer nothing more (`crate::seen`). Under the lock,
                // so no commit that names one again comes between.
                if !removed.is_empty() {
                    self.db()
                        .write(|tx| crate::seen::forget_mirrors(tx, &removed))?;
                }
            }
        }
        Ok(rep)
    }

    /// Starts a round of removals of `what`: marks the versions
    /// committed since the last round, calls `between`, then takes the
    /// lock commits hold (a dry run, which removes nothing, does not)
    /// and marks those committed while it waited. Commits wait until
    /// the guard it returns is dropped.
    fn round(
        &self,
        m: &mut Marks,
        skip: &HashSet<i64>,
        dry_run: bool,
        between: &mut dyn FnMut(&[Digest]),
        what: &[Digest],
    ) -> Result<Option<RwLockWriteGuard<'_, ()>>> {
        self.mark_versions(m, skip)?;
        between(what);
        let g = (!dry_run).then(|| self.gc_lock.write().unwrap_or_else(|e| e.into_inner()));
        self.mark_versions(m, skip)?;
        // Written with the versions that make them, under the lock;
        // held changes and redactions are written holding it shared.
        self.mark_history(m)?;
        self.mark_held(m)?;
        Ok(g)
    }

    /// Marks what the versions past the last marked reach, but those in
    /// `skip` (a dry run's, which retention would remove).
    fn mark_versions(&self, m: &mut Marks, skip: &HashSet<i64>) -> Result<()> {
        type Row = (i64, i64, Digest, Option<Digest>);
        let rows: Vec<Row> = self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT id, repo, root, view FROM versions WHERE id > ?1 ORDER BY id",
            )?;
            let v = st
                .query_map([m.last], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, rusqlite::Error>(v)
        })?;
        let mut read_again = false;
        for (id, repo, root, view) in rows {
            m.last = m.last.max(id);
            if skip.contains(&id) {
                continue;
            }
            // Read after the versions: it has every repository they are
            // of but those deleted since, with their versions.
            if !m.repos.contains_key(&repo) && !read_again {
                m.repos = self.repos()?.into_iter().map(|r| (r.id, r)).collect();
                read_again = true;
            }
            let Some(r) = m.repos.get(&repo) else {
                continue;
            };
            let f = self.format(&r.format)?;
            let store = r.store();
            let objects = m.objects.entry(r.storage.clone()).or_default();
            let keep = m.blobs.entry(r.storage.clone()).or_default();
            for root in [Some(root), view].into_iter().flatten() {
                let reached = self.objects().reach(&root, objects, &mut |e| {
                    if let Entry::Blob { sha256, .. } = e {
                        keep.insert(*sha256);
                        keep.extend(f.references(e, &store));
                    }
                });
                match reached {
                    // Retention let it go since it was listed, and
                    // another collection removed its trees.
                    Err(Error::Corrupt(_)) if !self.version_there(id)? => break,
                    r => r?,
                }
            }
        }
        Ok(())
    }

    /// Marks the blobs proxies' caches name.
    fn mark_cache(&self, m: &mut Marks) -> Result<()> {
        for r in self.repos()? {
            if r.kind == Kind::Proxy {
                let blobs = self.cache_blobs(r.id)?;
                m.blobs.entry(r.storage).or_default().extend(blobs);
            }
        }
        Ok(())
    }

    /// Marks the blobs the versions of files name ([`crate::history`]):
    /// roots of their own, whatever versions of the repository are left.
    fn mark_history(&self, m: &mut Marks) -> Result<()> {
        for (storage, d, _) in self.history_blobs()? {
            m.blobs.entry(storage).or_default().insert(d);
        }
        Ok(())
    }

    /// Marks the blobs held changes put (and what those reference),
    /// redacted blobs, and the trees and blobs of the changes the gate
    /// checks now ([`Engine::name_checked`]): roots of their own.
    fn mark_held(&self, m: &mut Marks) -> Result<()> {
        let (checked, roots) = self.checked_now();
        let blobs = self.held_blobs()?.into_iter().chain(self.redacted_blobs()?);
        for (storage, d) in blobs.chain(checked) {
            m.blobs.entry(storage).or_default().insert(d);
        }
        // The trees the changes being checked make, which no version
        // names yet.
        for (storage, root) in roots {
            let objects = m.objects.entry(storage.clone()).or_default();
            let keep = m.blobs.entry(storage).or_default();
            let reached = self.objects().reach(&root, objects, &mut |e| {
                if let Entry::Blob { sha256, .. } = e {
                    keep.insert(*sha256);
                }
            });
            match reached {
                // Not there whole (taken before it was named): its
                // commit is refused, and nothing else is kept by it.
                Err(Error::Corrupt(_)) => {}
                r => r?,
            }
        }
        Ok(())
    }

    /// The blobs only versioned mirrors' versions name (and what formats
    /// say those reference): no other repository's version, proxy's
    /// cache, file's version, held change or redaction names them. What
    /// a backup without the mirrors leaves out, with the mirrors'
    /// versions.
    pub fn mirrors_only(&self) -> Result<HashSet<Digest>> {
        // No mirror keeps a version: none to walk the others for.
        let any: bool = self.db().read(|c| {
            c.query_row(
                "SELECT EXISTS (SELECT 1 FROM versions v JOIN repos r ON r.id = v.repo
                                WHERE r.kind = 'mirror')",
                [],
                |r| r.get(0),
            )
        })?;
        if !any {
            return Ok(HashSet::new());
        }
        let repos: HashMap<i64, RepoInfo> = self.repos()?.into_iter().map(|r| (r.id, r)).collect();
        let rows: Vec<(i64, Digest, Option<Digest>)> = self.db().read(|c| {
            let mut st = c.prepare("SELECT repo, root, view FROM versions")?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })?;
        let (mut mirrors, mut others) = (HashSet::new(), HashSet::new());
        // Tree objects walked, by side: one both name is walked by each.
        let (mut walked_m, mut walked_o) = (HashSet::new(), HashSet::new());
        for (repo, root, view) in rows {
            let Some(r) = repos.get(&repo) else {
                continue;
            };
            let f = self.format(&r.format)?;
            let store = r.store();
            let (keep, walked) = if r.kind == Kind::Mirror {
                (&mut mirrors, &mut walked_m)
            } else {
                (&mut others, &mut walked_o)
            };
            for root in [Some(root), view].into_iter().flatten() {
                self.objects().reach(&root, walked, &mut |e| {
                    if let Entry::Blob { sha256, .. } = e {
                        keep.insert(*sha256);
                        keep.extend(f.references(e, &store));
                    }
                })?;
            }
        }
        for r in repos.values().filter(|r| r.kind == Kind::Proxy) {
            others.extend(self.cache_blobs(r.id)?);
        }
        others.extend(self.history_blobs()?.into_iter().map(|(_, d, _)| d));
        others.extend(
            self.held_blobs()?
                .into_iter()
                .chain(self.redacted_blobs()?)
                .map(|(_, d)| d),
        );
        mirrors.retain(|d| !others.contains(d));
        Ok(mirrors)
    }

    /// Whether version `id` is still there: retention lets versions go
    /// while a collection runs.
    pub(crate) fn version_there(&self, id: i64) -> Result<bool> {
        Ok(self
            .db()
            .read(|c| {
                c.query_row("SELECT 1 FROM versions WHERE id = ?1", [id], |_| Ok(()))
                    .optional()
            })?
            .is_some())
    }
}
