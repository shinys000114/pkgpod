// SPDX-License-Identifier: AGPL-3.0-only

//! Consistency check: every version of every versioned repository can
//! be read whole (state and served trees), and every blob they name, and
//! what formats say those blobs reference, and every blob a proxy's
//! cache names, is in the store with its size; the blobs [`enum@Hash`] takes
//! are read through for their sha256 too. Problems are listed, not
//! fatal.
//!
//! A storage found offline ([`Engine::check_storages`]) is skipped,
//! and said so: an empty mount point is not every blob missing. A blob
//! found damaged or missing is then looked for again, reading no blob:
//! every proxy cache and version (with its labels) on its storage that
//! names it ([`Bad::uses`]).
//!
//! The server's daily scrub is this check, of a share of the blobs'
//! sha256 a day, read at most [`Options::rate`] bytes a second and
//! resting while [`Options::pause`] says the server is busy.
//!
//! A blob found of other bytes, or of another size than named, is
//! marked so in its store ([`Store::mark_damaged`]), which then
//! replaces it on the next write of its content; one read through and
//! found whole loses a mark it had. A blob marked is damaged to every
//! check, read through or not ([`Damage::Marked`]), until then. One that
//! could not be read, tried twice, is told ([`Damage::Unreadable`]) and
//! nothing more: a read error may pass (a disk's moment, too many files
//! open), and its bytes may be whole.
//!
//! A version that retention let go while the check ran, its trees
//! removed by a collection, is skipped, as the collection does.
//!
//! A versioned mirror's blobs (a large archive's every file, which its
//! upstream still has) are read through only when asked
//! ([`Options::mirrors`]); otherwise those no other repository names
//! are checked by their size alone ([`CheckReport::by_size`]). Mirrors
//! are checked last, so a blob another repository names too is read
//! through for that one.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pkgpod_base::Digest;
use pkgpod_base::store::Store;
use rusqlite::params;
use serde::Serialize;

use crate::format::Format;
use crate::tree::Entry;
use crate::{Engine, Result};

/// Which blobs a check reads through for their sha256.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase", tag = "kind")]
pub enum Hash {
    /// None: their presence and size only.
    #[default]
    None,
    /// Every one.
    All,
    /// Share `part` of `of`, by the first byte of the blob's sha256
    /// ([`Hash::takes`]): `of` checks, one of each share, read every
    /// blob once.
    Share { part: u64, of: u64 },
}

impl Hash {
    /// Day `day`'s (Unix days) share of a pass over every blob in
    /// `days` days; none for 0 days.
    pub fn of_day(day: i64, days: u64) -> Hash {
        match days {
            0 => Hash::None,
            1 => Hash::All,
            of => Hash::Share {
                part: day.rem_euclid(of as i64) as u64,
                of,
            },
        }
    }

    /// Whether blob `d` is read through: of a share, when the first
    /// byte of its sha256 falls in it (each byte in one share; with more
    /// shares than bytes, some hold none).
    pub fn takes(&self, d: &Digest) -> bool {
        match *self {
            Hash::None => false,
            Hash::All => true,
            Hash::Share { part, of } => u64::from(d.0[0]) * of / 256 == part,
        }
    }
}

/// How a check goes ([`Engine::check_with`]).
pub struct Options<'a> {
    pub hash: Hash,
    /// Bytes read each second at most, hashing; 0: as fast as the disk
    /// gives them.
    pub rate: u64,
    /// Asked before each blob and as one is read: while it says so, the
    /// check rests ([`REST`] at a time) before it goes on.
    pub pause: &'a dyn Fn() -> bool,
    /// Whether each storage online is looked at for its mark too (read
    /// only: what the engine found as it started stays): one without
    /// it, its disk gone since, is skipped as one offline and listed in
    /// [`CheckReport::lost`]. Not for an engine on copies of the
    /// storages, which hold no mark (a backup's).
    pub marks: bool,
    /// Whether the blobs only versioned mirrors' versions name are read
    /// through as [`Options::hash`] says, too; otherwise their size is
    /// checked alone.
    pub mirrors: bool,
}

/// A check that never rests.
static NEVER: fn() -> bool = || false;

impl Options<'_> {
    /// Presence and size only, or (`deep`) every blob's sha256 too (but
    /// those only versioned mirrors name), as fast as the disk goes,
    /// never resting.
    pub fn deep(deep: bool) -> Options<'static> {
        Options {
            hash: if deep { Hash::All } else { Hash::None },
            rate: 0,
            pause: &NEVER,
            marks: false,
            mirrors: false,
        }
    }
}

/// How long a check rests before it asks [`Options::pause`] again.
pub const REST: Duration = Duration::from_secs(1);

#[derive(Debug, Default, Clone, Serialize)]
pub struct CheckReport {
    pub repos: usize,
    pub versions: usize,
    pub objects: usize,
    /// Blobs whose presence and size were checked.
    pub blobs: usize,
    /// Which blobs were read through for their sha256; how many there
    /// were, and their bytes.
    pub hash: Hash,
    pub hashed: usize,
    pub hashed_bytes: u64,
    /// Blobs only versioned mirrors name that the hash would have read
    /// through, checked by their size alone ([`Options::mirrors`]).
    pub by_size: usize,
    /// How long it rested, while [`Options::pause`] said so.
    pub rested: Duration,
    /// The storages found offline, skipped.
    pub offline: Vec<Offline>,
    /// The storages online whose directories hold their marks no more
    /// ([`Options::marks`]), skipped too.
    pub lost: Vec<Offline>,
    /// The first problems found (at most 200).
    pub problems: Vec<String>,
    /// How many problems there are.
    pub total: usize,
    /// The first blobs found damaged or missing (at most [`BAD`]), each
    /// with what names it.
    pub bad: Vec<Bad>,
    /// How many there are.
    pub bad_total: usize,
}

impl CheckReport {
    pub fn ok(&self) -> bool {
        self.total == 0
    }

    /// The problems not listed.
    pub fn more(&self) -> usize {
        self.total - self.problems.len()
    }
}

/// A storage found offline, which a check skips: why (in words that
/// name no path), how many repositories a check reads are on it, and
/// what to do ([`Engine::storage_remedy`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Offline {
    pub storage: String,
    #[serde(skip)]
    pub path: std::path::PathBuf,
    pub why: String,
    pub repos: usize,
    pub remedy: String,
}

impl Offline {
    /// In words: "storage hdd (/srv/hdd) is offline: its directory is
    /// empty, without its mark (not mounted?); mount its disk and start
    /// the server again".
    pub fn said(&self) -> String {
        format!(
            "storage {} ({}) is offline: {}; {}",
            self.storage,
            self.path.display(),
            self.why,
            self.remedy
        )
    }
}

/// What is wrong with a blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase", tag = "problem")]
pub enum Damage {
    /// Not in its store.
    Missing,
    /// There with `has` bytes, `expected` named.
    Size { has: u64, expected: u64 },
    /// There, its bytes not of that sha256.
    Sha256,
    /// There, marked damaged by a check before ([`Store::mark_damaged`]),
    /// not read through by this one.
    Marked,
    /// There, and could not be read (twice): told, not marked.
    Unreadable,
}

impl Damage {
    /// In words, after the blob's name.
    pub fn said(&self) -> String {
        match self {
            Damage::Missing => "is missing from the store".into(),
            Damage::Size { has, expected } => format!("has {has} bytes, {expected} expected"),
            Damage::Sha256 => "does not have that sha256".into(),
            Damage::Marked => "is marked damaged by an earlier check".into(),
            Damage::Unreadable => "could not be read".into(),
        }
    }
}

/// A blob found damaged or missing in storage `storage`'s store.
#[derive(Debug, Clone, Serialize)]
pub struct Bad {
    pub storage: String,
    pub sha256: Digest,
    pub damage: Damage,
    /// What names it on that storage: every proxy's cache that does,
    /// and versions of each repository: the current one and those
    /// labelled, and at most [`USES`] others (the newest).
    pub uses: Vec<Use>,
    /// The versions that name it not in [`Bad::uses`].
    pub more: usize,
}

impl Bad {
    /// Whether a version names it (else a proxy's cache alone does, or
    /// nothing, as the check found).
    pub fn versioned(&self) -> bool {
        self.more > 0 || self.uses.iter().any(|u| u.version.is_some())
    }
}

/// A repository's use of a [`Bad`] blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Use {
    pub repo: String,
    /// The version that names it; None: the repository's proxy cache.
    pub version: Option<i64>,
    /// Whether that version is the repository's current one.
    pub current: bool,
    /// The labels on that version.
    pub labels: Vec<String>,
    /// Its paths there: of the version's state tree, or of what it
    /// serves when its state does not name it; a cache's rows.
    pub paths: Vec<String>,
}

impl Use {
    /// In words: "hello version 2 (current; labels prod): hello.txt",
    /// "up cache: pkgs/hello.txt".
    pub fn said(&self) -> String {
        let what = match self.version {
            Some(v) => {
                let mut notes = Vec::new();
                if self.current {
                    notes.push("current".to_string());
                }
                if !self.labels.is_empty() {
                    notes.push(format!("labels {}", self.labels.join(", ")));
                }
                if notes.is_empty() {
                    format!("{} version {v}", self.repo)
                } else {
                    format!("{} version {v} ({})", self.repo, notes.join("; "))
                }
            }
            None => format!("{} cache", self.repo),
        };
        format!("{what}: {}", self.paths.join(", "))
    }
}

/// Problems listed at most (the count goes on).
const SHOWN: usize = 200;

/// Blobs found bad listed at most, with what names them.
pub const BAD: usize = 1000;

/// Versions of a bad blob listed at most besides the current one and
/// those labelled.
pub const USES: usize = 20;

/// A directory, by storage, format (whose references are looked at)
/// and tree object.
type DirKey = (String, &'static str, Digest);

/// The paths under a directory that name bad blobs, with the blob.
type Under = Arc<Vec<(String, Digest)>>;

/// How a check reads blobs through: resting while it is to, and the
/// bytes read since `since` never ahead of the rate (a disk slower
/// than it gives at most a second's worth of credit).
struct Pace<'a> {
    opt: &'a Options<'a>,
    since: Instant,
    read: u64,
    rested: Duration,
}

impl<'a> Pace<'a> {
    fn new(opt: &'a Options<'a>) -> Pace<'a> {
        Pace {
            opt,
            since: Instant::now(),
            read: 0,
            rested: Duration::ZERO,
        }
    }

    /// Rests while the check is to, [`REST`] at a time; the rate counts
    /// from after.
    fn rest(&mut self) {
        if !(self.opt.pause)() {
            return;
        }
        let t = Instant::now();
        loop {
            std::thread::sleep(REST);
            if !(self.opt.pause)() {
                break;
            }
        }
        self.rested += t.elapsed();
        self.since = Instant::now();
        self.read = 0;
    }

    /// `n` bytes were read: waits until they took their time at the
    /// rate.
    fn took(&mut self, n: u64) {
        if self.opt.rate == 0 {
            return;
        }
        self.read += n;
        let due = Duration::from_secs_f64(self.read as f64 / self.opt.rate as f64);
        let gone = self.since.elapsed();
        if due > gone {
            std::thread::sleep(due - gone);
        } else if gone - due > Duration::from_secs(1) {
            self.since = Instant::now();
            self.read = 0;
        }
    }

    /// The sha256 of the file at `p` and its length, read at the pace.
    fn hash(&mut self, p: &Path) -> std::io::Result<(Digest, u64)> {
        struct Paced<'p, 'a> {
            f: std::fs::File,
            pace: &'p mut Pace<'a>,
        }
        impl Read for Paced<'_, '_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.pace.rest();
                let n = self.f.read(buf)?;
                self.pace.took(n as u64);
                Ok(n)
            }
        }
        let f = std::fs::File::open(p)?;
        Digest::of_reader(Paced { f, pace: self })
    }
}

impl Engine {
    /// Checks the repositories' versions and proxies' caches; `deep`
    /// also hashes every blob, but those only versioned mirrors name.
    pub fn check(&self, deep: bool) -> Result<CheckReport> {
        self.check_with(&Options::deep(deep))
    }

    /// [`Engine::check`]; with `mirrors`, `deep` hashes the blobs only
    /// versioned mirrors name too ([`Options::mirrors`]).
    pub fn check_with_mirrors(&self, deep: bool, mirrors: bool) -> Result<CheckReport> {
        self.check_with(&Options {
            mirrors,
            ..Options::deep(deep)
        })
    }

    /// Checks the repositories' versions and proxies' caches as `opt`
    /// says, then looks for what names each blob found bad.
    pub fn check_with(&self, opt: &Options) -> Result<CheckReport> {
        let mut rep = CheckReport {
            hash: opt.hash,
            ..Default::default()
        };
        let mut pace = Pace::new(opt);
        let note = |rep: &mut CheckReport, p: String| {
            rep.total += 1;
            if rep.problems.len() < SHOWN {
                rep.problems.push(p);
            }
        };
        // A blob found bad: listed while there are few.
        let found = |rep: &mut CheckReport, storage: &str, d: Digest, damage: Damage| {
            rep.bad_total += 1;
            if rep.bad.len() < BAD {
                rep.bad.push(Bad {
                    storage: storage.to_string(),
                    sha256: d,
                    damage,
                    uses: Vec::new(),
                    more: 0,
                });
            }
        };
        rep.offline = self.offline_storages()?;
        if opt.marks {
            rep.lost = self.marks_lost()?;
        }
        let offline: HashSet<String> = (rep.offline.iter().chain(&rep.lost))
            .map(|o| o.storage.clone())
            .collect();
        // Objects walked, by storage: a directory shared by repositories
        // on two storages is one object, but its blobs are in each.
        let mut seen: HashMap<String, HashSet<Digest>> = HashMap::new();
        let mut checked: HashSet<(String, Digest)> = HashSet::new();
        // Mirrors last: a blob another repository names too is read
        // through for that one, whatever `mirrors` says.
        let mut repos = self.repos()?;
        repos.sort_by_key(|r| r.kind == crate::Kind::Mirror);
        let sized = Options {
            hash: Hash::None,
            rate: opt.rate,
            pause: opt.pause,
            marks: opt.marks,
            mirrors: opt.mirrors,
        };
        for r in repos {
            if r.kind != crate::Kind::Proxy && !self.keeps_versions(&r)? {
                continue;
            }
            if offline.contains(&r.storage) {
                continue;
            }
            rep.repos += 1;
            let store = r.store();
            if r.kind == crate::Kind::Proxy {
                // What its cache names is there, of its size.
                for (d, size) in self.cache_sizes(r.id)? {
                    if !checked.insert((r.storage.clone(), d)) {
                        continue;
                    }
                    rep.blobs += 1;
                    pace.rest();
                    if let Some((damage, said)) =
                        blob(&store, &d, Some(size), opt, &mut pace, &mut rep)
                    {
                        note(&mut rep, format!("{}: cached blob {d} {said}", r.name));
                        found(&mut rep, &r.storage, d, damage);
                    }
                }
                continue;
            }
            let f = self.format(&r.format)?.clone();
            let objects = seen.entry(r.storage.clone()).or_default();
            let by_size = r.kind == crate::Kind::Mirror && !opt.mirrors;
            let opt = if by_size { &sized } else { opt };
            let versions = match self.versions(&r.name) {
                // Deleted meanwhile.
                Err(crate::Error::NotFound(_)) => continue,
                v => v?,
            };
            // A mirror that keeps versions has none before its first
            // sync is read in, which may take hours.
            if versions.is_empty() && r.kind != crate::Kind::Mirror {
                note(&mut rep, format!("{}: no versions", r.name));
            }
            'versions: for v in &versions {
                for (what, root) in [("state", Some(v.root)), ("served", v.view)] {
                    let Some(root) = root else {
                        continue;
                    };
                    let mut blobs: Vec<(Digest, Option<u64>)> = Vec::new();
                    let res = self.objects().reach(&root, objects, &mut |e| {
                        if let Entry::Blob { sha256, size, .. } = e {
                            blobs.push((*sha256, Some(*size)));
                            for d in f.references(e, &store) {
                                blobs.push((d, None));
                            }
                        }
                    });
                    match res {
                        // Retention let it go since it was listed, and a
                        // collection removed its trees (and maybe the
                        // blobs only it named): no problem, and no more
                        // of it looked at.
                        Err(crate::Error::Corrupt(_)) if !self.version_there(v.id)? => {
                            continue 'versions;
                        }
                        Err(e) => note(
                            &mut rep,
                            format!("{} version {} ({what} tree): {e}", r.name, v.seq),
                        ),
                        Ok(()) => {}
                    }
                    for (d, size) in blobs {
                        if !checked.insert((r.storage.clone(), d)) {
                            continue;
                        }
                        rep.blobs += 1;
                        if by_size && rep.hash.takes(&d) {
                            rep.by_size += 1;
                        }
                        pace.rest();
                        if let Some((damage, said)) =
                            blob(&store, &d, size, opt, &mut pace, &mut rep)
                        {
                            note(
                                &mut rep,
                                format!("{} version {}: blob {d} {said}", r.name, v.seq),
                            );
                            found(&mut rep, &r.storage, d, damage);
                        }
                    }
                }
                rep.versions += 1;
            }
            // The versions of its files, which no version may name.
            for (path, seq, d, size) in self.history_of(r.id)? {
                if !checked.insert((r.storage.clone(), d)) {
                    continue;
                }
                rep.blobs += 1;
                pace.rest();
                if let Some((damage, said)) = blob(&store, &d, Some(size), opt, &mut pace, &mut rep)
                {
                    note(
                        &mut rep,
                        format!("{}: version {seq} of {path}: blob {d} {said}", r.name),
                    );
                    found(&mut rep, &r.storage, d, damage);
                }
            }
        }
        rep.objects = seen.into_values().flatten().collect::<HashSet<_>>().len();
        rep.rested = pace.rested;
        self.uses(&mut rep.bad)?;
        Ok(rep)
    }

    /// The storages found offline ([`Engine::check_storages`]), by name:
    /// what a check skips.
    pub fn offline_storages(&self) -> Result<Vec<Offline>> {
        let off = self
            .offline
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        self.offline_of(off)
    }

    /// The storages online, as the engine found them as it started,
    /// whose directories hold their marks no more (a disk gone since),
    /// by name, with why; read only.
    pub fn marks_lost(&self) -> Result<Vec<Offline>> {
        let rows: Vec<(String, std::path::PathBuf, String)> = self.db().read(|c| {
            let mut st = c.prepare("SELECT name, path, id FROM storages ORDER BY name")?;
            st.query_map([], |r| {
                Ok((
                    r.get(0)?,
                    std::path::PathBuf::from(r.get::<_, String>(1)?),
                    r.get(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?;
        let mut lost = BTreeMap::new();
        for (name, path, id) in rows {
            if self.offline(&name).is_some() {
                continue;
            }
            if let Some(why) = crate::storage::problem(&path, &id) {
                lost.insert(name, why);
            }
        }
        self.offline_of(lost)
    }

    /// `off` (storage: why) as [`Offline`] entries.
    fn offline_of(&self, off: BTreeMap<String, String>) -> Result<Vec<Offline>> {
        if off.is_empty() {
            return Ok(Vec::new());
        }
        let mut repos: HashMap<String, usize> = HashMap::new();
        for r in self.repos()? {
            if r.makes_versions() || r.kind == crate::Kind::Proxy {
                *repos.entry(r.storage).or_default() += 1;
            }
        }
        let paths: HashMap<String, std::path::PathBuf> = self.storages()?.into_iter().collect();
        Ok(off
            .into_iter()
            .map(|(storage, why)| Offline {
                path: paths.get(&storage).cloned().unwrap_or_default(),
                repos: repos.get(&storage).copied().unwrap_or(0),
                remedy: Engine::storage_remedy(&storage, &why),
                storage,
                why,
            })
            .collect())
    }

    /// Whether `r` has versions to check: one that makes them, or a
    /// mirror set back to versions=false that still keeps some
    /// (retention takes them in time, labelled ones once unlabelled).
    fn keeps_versions(&self, r: &crate::RepoInfo) -> Result<bool> {
        if r.makes_versions() {
            return Ok(true);
        }
        if r.kind != crate::Kind::Mirror {
            return Ok(false);
        }
        Ok(self.db().read(|c| {
            c.query_row(
                "SELECT EXISTS (SELECT 1 FROM versions WHERE repo = ?1)",
                [r.id],
                |x| x.get(0),
            )
        })?)
    }

    /// Every blob proxy `repo_id`'s cache names, each once, with the
    /// size its rows say.
    fn cache_sizes(&self, repo_id: i64) -> Result<Vec<(Digest, u64)>> {
        Ok(self.db().read(|c| {
            let mut st = c.prepare(
                "SELECT sha256, max(size) FROM cache WHERE repo = ?1 AND sha256 IS NOT NULL
                 GROUP BY sha256",
            )?;
            st.query_map([repo_id], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }

    /// Fills in what names each of `bad` on its storage, reading no blob:
    /// each proxy's cache, and every version of each versioned
    /// repository (a mirror set back to versions=false too, while it
    /// keeps some), newest first, each tree object read once.
    fn uses(&self, bad: &mut [Bad]) -> Result<()> {
        if bad.is_empty() {
            return Ok(());
        }
        let mut by_storage: HashMap<String, HashMap<Digest, usize>> = HashMap::new();
        for (i, b) in bad.iter().enumerate() {
            by_storage
                .entry(b.storage.clone())
                .or_default()
                .insert(b.sha256, i);
        }
        // Each bad blob's versions listed besides the current and the
        // labelled ones.
        let mut others = vec![0usize; bad.len()];
        let mut memo: HashMap<DirKey, Under> = HashMap::new();
        for r in self.repos()? {
            let Some(these) = by_storage.get(&r.storage) else {
                continue;
            };
            if r.kind == crate::Kind::Proxy {
                let mut paths: BTreeMap<usize, Vec<String>> = BTreeMap::new();
                for (path, d) in self.cache_rows_of(r.id)? {
                    if let Some(&i) = these.get(&d) {
                        paths.entry(i).or_default().push(path);
                    }
                }
                for (i, paths) in paths {
                    bad[i].uses.push(Use {
                        repo: r.name.clone(),
                        version: None,
                        current: false,
                        labels: Vec::new(),
                        paths,
                    });
                }
                continue;
            }
            if !self.keeps_versions(&r)? {
                continue;
            }
            let f = self.format(&r.format)?.clone();
            let store = r.store();
            let versions = match self.versions(&r.name) {
                Err(crate::Error::NotFound(_)) => continue,
                v => v?,
            };
            for v in versions {
                // Each one's paths in the state tree, else in the served.
                let mut at: BTreeMap<usize, Vec<String>> = BTreeMap::new();
                for root in [Some(v.root), v.view].into_iter().flatten() {
                    let key = (r.storage.clone(), f.id(), root);
                    // A tree object not read whole: the check said so.
                    let Ok(under) = self.bad_under(key, these, f.as_ref(), &store, &mut memo)
                    else {
                        continue;
                    };
                    let mut here: BTreeMap<usize, Vec<String>> = BTreeMap::new();
                    for (p, d) in under.iter() {
                        here.entry(these[d]).or_default().push(p.clone());
                    }
                    for (i, paths) in here {
                        at.entry(i).or_insert(paths);
                    }
                }
                let current = r.current == Some(v.id);
                for (i, mut paths) in at {
                    if !current && v.labels.is_empty() {
                        if others[i] >= USES {
                            bad[i].more += 1;
                            continue;
                        }
                        others[i] += 1;
                    }
                    paths.sort();
                    paths.dedup();
                    bad[i].uses.push(Use {
                        repo: r.name.clone(),
                        version: Some(v.seq),
                        current,
                        labels: v.labels.clone(),
                        paths,
                    });
                }
            }
        }
        Ok(())
    }

    /// The paths under directory `key` that name a blob of `bad`, or
    /// whose blob references one as format `f` says; remembered by key.
    fn bad_under(
        &self,
        key: DirKey,
        bad: &HashMap<Digest, usize>,
        f: &dyn Format,
        store: &Store,
        memo: &mut HashMap<DirKey, Under>,
    ) -> Result<Under> {
        if let Some(u) = memo.get(&key) {
            return Ok(u.clone());
        }
        let mut out = Vec::new();
        for (name, e) in self.objects().get(&key.2)?.iter() {
            match e {
                Entry::Dir { id } => {
                    let sub = (key.0.clone(), key.1, *id);
                    for (p, d) in self.bad_under(sub, bad, f, store, memo)?.iter() {
                        out.push((format!("{name}/{p}"), *d));
                    }
                }
                Entry::Blob { sha256, .. } => {
                    if bad.contains_key(sha256) {
                        out.push((name.clone(), *sha256));
                    }
                    for d in f.references(e, store) {
                        if bad.contains_key(&d) {
                            out.push((name.clone(), d));
                        }
                    }
                }
                _ => {}
            }
        }
        let out = Arc::new(out);
        memo.insert(key, out.clone());
        Ok(out)
    }

    /// Every row of proxy `repo_id`'s cache that names a blob: its path
    /// and the blob.
    fn cache_rows_of(&self, repo_id: i64) -> Result<Vec<(String, Digest)>> {
        Ok(self.db().read(|c| {
            let mut st = c.prepare(
                "SELECT path, sha256 FROM cache WHERE repo = ?1 AND sha256 IS NOT NULL
                 ORDER BY path",
            )?;
            st.query_map(params![repo_id], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }
}

/// What is wrong with blob `d` in `store`, if anything, and that in
/// words: there, of `size` when one is named, not marked damaged by a
/// check before, and of its sha256 when `opt` takes it (read at `pace`,
/// counted in `rep`). Another size or other bytes are marked damaged,
/// bytes read whole of the sha256 lose a mark; a read that fails is
/// tried once more ([`twice`]), then told, and nothing else done: an
/// error is no sign of other bytes.
fn blob(
    store: &Store,
    d: &Digest,
    size: Option<u64>,
    opt: &Options,
    pace: &mut Pace,
    rep: &mut CheckReport,
) -> Option<(Damage, String)> {
    let said = |damage: Damage| Some((damage, damage.said()));
    let unread = |e: std::io::Error| {
        Some((
            Damage::Unreadable,
            format!("{}: {e}", Damage::Unreadable.said()),
        ))
    };
    let path = store.path(d);
    let md = match twice(|| std::fs::metadata(&path)) {
        Ok(m) if m.is_file() => m,
        Ok(_) => return said(Damage::Missing),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return said(Damage::Missing),
        Err(e) => return unread(e),
    };
    // Marked, for the next write of its content to replace it (a file
    // of its length is taken as there; one marked is not, to a copy or
    // a push either): an upload of the same file, a proxy's fetch. A
    // store the check cannot write to (a backup's, read only) keeps no
    // mark.
    if let Some(s) = size
        && md.len() != s
    {
        let _ = store.mark_damaged(d);
        return said(Damage::Size {
            has: md.len(),
            expected: s,
        });
    }
    if !opt.hash.takes(d) {
        return if store.damaged(d) {
            said(Damage::Marked)
        } else {
            None
        };
    }
    rep.hashed += 1;
    let damage = match twice(|| pace.hash(&path)) {
        Ok((got, n)) => {
            rep.hashed_bytes += n;
            (got != *d).then_some(Damage::Sha256)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return said(Damage::Missing),
        Err(e) => return unread(e),
    };
    // Found whole (a copy put back): unmarked.
    let _ = match damage {
        Some(_) => store.mark_damaged(d),
        None => store.unmark(d),
    };
    damage.and_then(said)
}

/// `read`, and once more when it fails other than as not found: a
/// read error may pass (a disk's moment, too many files open).
fn twice<T>(mut read: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    match read() {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => read(),
        r => r,
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};

    use super::*;

    /// A read that fails is tried once more, one not found is not.
    #[test]
    fn scrub_a_failed_read_is_tried_once_more() {
        let tries = |fails: usize, kind: ErrorKind| {
            let mut n = 0;
            let got = twice(|| {
                n += 1;
                if n <= fails {
                    Err(Error::from(kind))
                } else {
                    Ok(n)
                }
            });
            (got.map_err(|e| e.kind()), n)
        };
        assert_eq!(tries(0, ErrorKind::Other), (Ok(1), 1));
        assert_eq!(tries(1, ErrorKind::Other), (Ok(2), 2));
        assert_eq!(tries(2, ErrorKind::Other), (Err(ErrorKind::Other), 2));
        assert_eq!(tries(1, ErrorKind::NotFound), (Err(ErrorKind::NotFound), 1));
    }
}
