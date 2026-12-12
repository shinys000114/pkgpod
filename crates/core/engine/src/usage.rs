// SPDX-License-Identifier: AGPL-3.0-only

//! What a hosted repository holds, in logical bytes ([`Engine::measure`],
//! kept in `repo_usage` and read by [`Engine::usage`]): every blob its
//! versions' trees name (state and served, of every version it keeps),
//! the blobs their formats say those reference (an OCI manifest's
//! config and layers, which are no leaves of its tree), the blobs its
//! held changes put and those its files' versions name
//! ([`crate::history`]). A blob counts once in the repository, by its
//! sha256, whatever names it there; one another repository holds too
//! counts in each, though their storage keeps one copy of it (what a
//! delete frees on disk may be less). A leaf's size is its entry's; a
//! referenced blob's is its file's in the store (an OCI layer's is the
//! bytes its push uploaded, not the size its manifest states), and one
//! not there counts nothing.
//!
//! The walk is the garbage collection's mark ([`crate::Objects::reach`])
//! of one repository: each tree object is read once, so versions that
//! share a directory cost the parts they do not share. It takes no
//! lock: a version retention lets go meanwhile is left out.
//!
//! Proxies (their caches have sizes and a limit of their own) and
//! mirrors (their syncs measure their trees) are not measured here.

use std::collections::{HashMap, HashSet};

use pkgpod_base::store::Store;
use pkgpod_base::{Digest, now};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::format::{Format, RepoInfo};
use crate::tree::{Change, Entry};
use crate::{Engine, Error, Kind, Result};

/// What a measure found of a hosted repository ([`Engine::measure`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Usage {
    /// The logical bytes of every blob it holds, each once.
    pub bytes: u64,
    /// How many blobs those are.
    pub blobs: u64,
    /// The versions it keeps.
    pub versions: u64,
    /// Of `bytes`, those of blobs only its held changes put: no version
    /// names them, nor a file's version.
    pub held_bytes: u64,
    /// Of `bytes`, those of blobs only its files' versions name: no
    /// version names them.
    pub history_bytes: u64,
    /// When it was measured, unix seconds.
    pub measured: i64,
}

/// What holds a blob, as a walk found it first: versions are walked
/// first, then files' versions, then held changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Holder {
    Version,
    History,
    Held,
}

/// A version of a repository, as a walk reads it.
pub(crate) struct VersionRow {
    pub id: i64,
    pub seq: i64,
    pub root: Digest,
    pub view: Option<Digest>,
    pub summary: String,
}

/// The blobs a walk of a repository found, each once, with its size
/// (none yet for a blob only referenced: [`Blobs::sized`] reads it from
/// the store) and what held it first.
pub(crate) struct Blobs<'a> {
    f: &'a dyn Format,
    store: Store,
    found: HashMap<Digest, (Option<u64>, Holder)>,
    /// The tree objects read.
    objects: HashSet<Digest>,
}

impl<'a> Blobs<'a> {
    pub(crate) fn new(f: &'a dyn Format, r: &RepoInfo) -> Blobs<'a> {
        Blobs {
            f,
            store: r.store(),
            found: HashMap::new(),
            objects: HashSet::new(),
        }
    }

    /// Takes a leaf held by `by`: a blob with its size, and the blobs
    /// its format says it references.
    fn leaf(&mut self, e: &Entry, by: Holder) {
        let Entry::Blob { sha256, size, .. } = e else {
            return;
        };
        self.blob(*sha256, *size, by);
        for d in self.f.references(e, &self.store) {
            self.found.entry(d).or_insert((None, by));
        }
    }

    /// Takes blob `d` of `size` bytes, held by `by`.
    pub(crate) fn blob(&mut self, d: Digest, size: u64, by: Holder) {
        let at = self.found.entry(d).or_insert((None, by));
        if at.0.is_none() {
            at.0 = Some(size);
        }
    }

    /// Sizes the blobs only referenced by their files in the store; one
    /// not there is not held.
    pub(crate) fn sized(&mut self) {
        let store = &self.store;
        self.found.retain(|d, (size, _)| {
            if size.is_none() {
                *size = std::fs::metadata(store.path(d)).ok().map(|m| m.len());
            }
            size.is_some()
        });
    }

    pub(crate) fn has(&self, d: &Digest) -> bool {
        self.found.contains_key(d)
    }

    /// Each blob found, its size (0 for one only referenced, before
    /// [`Blobs::sized`]) and what held it first.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&Digest, u64, Holder)> {
        self.found
            .iter()
            .map(|(d, (size, by))| (d, size.unwrap_or(0), *by))
    }
}

impl Engine {
    /// Measures hosted repository `r` by the walk the module describes
    /// and keeps what it found as its usage, unless it was deleted
    /// meanwhile.
    pub fn measure(&self, r: &RepoInfo) -> Result<Usage> {
        let u = self.walk_usage(r)?;
        self.db().write(|tx| {
            tx.execute(
                "INSERT INTO repo_usage
                   (repo, bytes, blobs, versions, held_bytes, history_bytes, measured)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7 WHERE EXISTS (SELECT 1 FROM repos WHERE id = ?1)
                 ON CONFLICT (repo) DO UPDATE SET
                   bytes = excluded.bytes, blobs = excluded.blobs,
                   versions = excluded.versions, held_bytes = excluded.held_bytes,
                   history_bytes = excluded.history_bytes, measured = excluded.measured",
                params![
                    r.id,
                    sql_int(u.bytes),
                    sql_int(u.blobs),
                    sql_int(u.versions),
                    sql_int(u.held_bytes),
                    sql_int(u.history_bytes),
                    u.measured
                ],
            )
        })?;
        self.quota_measured(r, &u);
        Ok(u)
    }

    /// What repository `r`'s last measure found; none where it was not
    /// measured (since it was made, or taken in from a dump).
    pub fn usage(&self, r: &RepoInfo) -> Result<Option<Usage>> {
        let got = self.db().read(|c| {
            c.query_row(
                "SELECT bytes, blobs, versions, held_bytes, history_bytes, measured
                 FROM repo_usage WHERE repo = ?1",
                [r.id],
                |x| {
                    let n = |i: usize| -> rusqlite::Result<u64> {
                        Ok(x.get::<_, i64>(i)?.max(0) as u64)
                    };
                    Ok(Usage {
                        bytes: n(0)?,
                        blobs: n(1)?,
                        versions: n(2)?,
                        held_bytes: n(3)?,
                        history_bytes: n(4)?,
                        measured: x.get(5)?,
                    })
                },
            )
            .optional()
        })?;
        Ok(got)
    }

    /// What hosted repository `r` holds now, as [`Engine::measure`]
    /// finds it, not kept. Refused for a repository not hosted, and for
    /// one on a storage found offline (its referenced blobs could not be
    /// sized).
    pub(crate) fn walk_usage(&self, r: &RepoInfo) -> Result<Usage> {
        if r.kind != Kind::Hosted {
            return Err(Error::Invalid(format!(
                "{} is a {} repository: only hosted ones are measured",
                r.name,
                r.kind.as_str()
            )));
        }
        let (mut b, versions) = self.blobs_held(r, &self.version_rows(r.id)?, None)?;
        b.sized();
        let mut u = Usage {
            versions,
            measured: now(),
            ..Usage::default()
        };
        for (_, size, by) in b.iter() {
            u.bytes += size;
            u.blobs += 1;
            match by {
                Holder::Version => {}
                Holder::History => u.history_bytes += size,
                Holder::Held => u.held_bytes += size,
            }
        }
        Ok(u)
    }

    /// The blobs repository `r` holds: those versions `rows` name, its
    /// files' versions but `skip` (a path and a number) and its held
    /// changes, not yet sized ([`Blobs::sized`]); and how many of the
    /// versions were there to walk. Refused on a storage found offline.
    pub(crate) fn blobs_held<'a>(
        &'a self,
        r: &RepoInfo,
        rows: &[VersionRow],
        skip: Option<(&str, i64)>,
    ) -> Result<(Blobs<'a>, u64)> {
        let skip = |path: &str, seq: i64| skip.is_some_and(|(p, s)| p == path && s == seq);
        self.blobs_held_but(r, rows, &skip)
    }

    /// [`Engine::blobs_held`], but the files' versions (a path and a
    /// number) `skip` says.
    pub(crate) fn blobs_held_but<'a>(
        &'a self,
        r: &RepoInfo,
        rows: &[VersionRow],
        skip: &dyn Fn(&str, i64) -> bool,
    ) -> Result<(Blobs<'a>, u64)> {
        if let Some(why) = self.offline(&r.storage) {
            return Err(Error::Offline(format!(
                "storage {} is offline: {why}",
                r.storage
            )));
        }
        let mut b = Blobs::new(self.format(&r.format)?.as_ref(), r);
        let versions = self.walk_versions(rows, &mut b, Holder::Version)?;
        for (path, seq, sha, size) in self.history_of(r.id)? {
            if skip(&path, seq) {
                continue;
            }
            b.blob(sha, size, Holder::History);
        }
        self.walk_held(r.id, &mut b)?;
        Ok((b, versions))
    }

    /// Repository `repo`'s (by id) versions, oldest first.
    pub(crate) fn version_rows(&self, repo: i64) -> Result<Vec<VersionRow>> {
        Ok(self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT id, seq, root, view, summary FROM versions WHERE repo = ?1 ORDER BY seq",
            )?;
            st.query_map([repo], |x| {
                Ok(VersionRow {
                    id: x.get(0)?,
                    seq: x.get(1)?,
                    root: x.get(2)?,
                    view: x.get(3)?,
                    summary: x.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }

    /// Takes into `b` the blobs versions `rows` name, held by `by`: their
    /// state and served trees, each tree object read once. A version
    /// retention let go meanwhile (its trees taken by a collection) is
    /// left out. How many were there.
    pub(crate) fn walk_versions(
        &self,
        rows: &[VersionRow],
        b: &mut Blobs,
        by: Holder,
    ) -> Result<u64> {
        let mut walked = 0;
        'rows: for v in rows {
            for root in [Some(v.root), v.view].into_iter().flatten() {
                let mut objects = std::mem::take(&mut b.objects);
                let reached = self
                    .objects()
                    .reach(&root, &mut objects, &mut |e| b.leaf(e, by));
                b.objects = objects;
                match reached {
                    Err(Error::Corrupt(_)) if !self.version_there(v.id)? => continue 'rows,
                    r => r?,
                }
            }
            walked += 1;
        }
        Ok(walked)
    }

    /// Takes into `b` the blobs repository `repo`'s (by id) held changes
    /// put, and what those reference.
    fn walk_held(&self, repo: i64, b: &mut Blobs) -> Result<()> {
        let rows: Vec<(i64, String)> = self.db().read(|c| {
            let mut st = c.prepare_cached("SELECT id, changes FROM held WHERE repo = ?1")?;
            st.query_map([repo], |x| Ok((x.get(0)?, x.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })?;
        for (id, changes) in rows {
            let changes: Vec<Change> = serde_json::from_str(&changes)
                .map_err(|e| Error::Corrupt(format!("held change {id}: its changes: {e}")))?;
            for e in changes.iter().filter_map(|c| c.new.as_ref()) {
                b.leaf(e, Holder::Held);
            }
        }
        Ok(())
    }
}

/// `n` as SQLite keeps it.
fn sql_int(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use pkgpod_base::db::Db;
    use serde_json::{Value, json};

    use super::*;
    use crate::format::NoSigner;
    use crate::{Item, NewRepo, Origin};

    /// Files named `<name>_<version>`; a leaf's metadata may name blobs
    /// it references (`refs`, their sha256 in hex), as an OCI manifest's
    /// names its config and layers.
    pub(crate) struct Toy;

    impl Format for Toy {
        fn id(&self) -> &'static str {
            "toy"
        }
        fn title(&self) -> &'static str {
            "Toy"
        }
        fn kinds(&self) -> &'static [Kind] {
            &[Kind::Hosted, Kind::Mirror]
        }
        fn settings(&self, kind: Kind) -> Vec<crate::settings::Field> {
            match kind {
                Kind::Mirror => crate::settings::mirror_kept(),
                _ => vec![crate::settings::Field::list(
                    crate::history::SETTING,
                    "Files kept as versions.",
                )],
            }
        }
        fn catalog(&self, path: &str, _: &Entry) -> Option<Item> {
            let (name, version) = path.rsplit('/').next()?.split_once('_')?;
            Some(Item {
                name: name.into(),
                version: version.into(),
                extra: String::new(),
            })
        }
        fn references(&self, entry: &Entry, _: &Store) -> Vec<Digest> {
            let Entry::Blob { meta, .. } = entry else {
                return vec![];
            };
            meta.get("refs")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|d| d.as_str()?.parse().ok())
                .collect()
        }
    }

    pub(crate) fn engine(dir: &std::path::Path) -> Engine {
        let db = Arc::new(Db::open(&dir.join("pkgpod.db")).unwrap());
        Engine::open(
            db,
            &dir.join("main"),
            vec![Arc::new(Toy)],
            Arc::new(NoSigner),
        )
        .unwrap()
    }

    pub(crate) fn repo(e: &Engine, name: &str, kind: Kind, settings: Value) -> RepoInfo {
        let n = NewRepo {
            name: name.into(),
            format: "toy".into(),
            kind,
            storage: None,
            settings,
        };
        e.create_repo(n, "test").unwrap()
    }

    /// A blob of `body` in `r`'s store, as an entry with `meta`.
    pub(crate) fn blob(r: &RepoInfo, body: &str, meta: Value) -> Entry {
        let (sha, size) = r.store().put_bytes(body.as_bytes()).unwrap();
        Entry::blob(sha, size, meta)
    }

    /// Commits a version of `r` that puts each (path, entry) of `put`
    /// (none: removes the path).
    pub(crate) fn commit(e: &Engine, r: &RepoInfo, put: &[(&str, Option<&Entry>)]) {
        e.change(r, "test", |_, ed| {
            for (p, x) in put {
                match x {
                    Some(x) => ed.put(p, (*x).clone())?,
                    None => {
                        ed.remove(p)?;
                    }
                }
            }
            Ok(format!("{} paths", put.len()))
        })
        .unwrap();
    }

    /// Holds a change of `r` that puts each (path, entry) of `put`.
    pub(crate) fn hold(e: &Engine, r: &RepoInfo, put: &[(&str, &Entry)]) -> i64 {
        let changes: Vec<Change> = put
            .iter()
            .map(|(p, x)| Change {
                path: p.to_string(),
                old: None,
                new: Some((*x).clone()),
            })
            .collect();
        let (who, origin) = ("dev", Origin::Upload);
        e.hold(
            r.id,
            None,
            &changes,
            &[],
            who,
            &origin,
            None,
            &json!({}),
            "up",
            None,
        )
        .unwrap()
    }

    /// A repository's versions sharing blobs (one at two paths), a file
    /// kept as versions, a held change and another repository with the
    /// same blob: each blob counts once in each repository; what only
    /// files' versions or held changes keep is told apart; the measure
    /// is kept, and read back.
    #[test]
    fn a_measure_counts_each_blob_once_in_its_repository() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = repo(
            &e,
            "hello",
            Kind::Hosted,
            json!({"file_history": ["docs/=0"]}),
        );
        let (aaaa, x1, x22) = (
            blob(&r, "aaaa", json!({})),
            blob(&r, "x1", json!({})),
            blob(&r, "x22", json!({})),
        );
        commit(&e, &r, &[("a_1", Some(&aaaa)), ("docs/x_1", Some(&x1))]);
        commit(&e, &r, &[("copy_1", Some(&aaaa)), ("docs/x_1", Some(&x22))]);
        commit(&e, &r, &[("a_1", None)]);
        assert_eq!(e.usage(&r).unwrap(), None, "not measured yet");
        let u = e.measure(&r).unwrap();
        let versions = e.versions("hello").unwrap().len() as u64;
        assert!(versions >= 4, "{versions}");
        let want = Usage {
            bytes: 4 + 2 + 3,
            blobs: 3,
            versions,
            held_bytes: 0,
            history_bytes: 0,
            measured: u.measured,
        };
        assert_eq!(u, want);
        assert!(u.measured >= now() - 5);
        assert_eq!(e.usage(&r).unwrap(), Some(want));

        // A held change: what only it puts is its own; a blob a version
        // names is not.
        let c5 = blob(&r, "ccccc", json!({}));
        hold(&e, &r, &[("c_1", &c5), ("again_1", &aaaa)]);
        // Retention keeps the current version alone: the older content
        // of docs/x_1 is its file's version only.
        e.update_settings("hello", &json!({"keep_versions": 0, "keep_days": 0}))
            .unwrap();
        e.prune(&e.repo("hello").unwrap()).unwrap();
        let u = e.measure(&r).unwrap();
        let want = Usage {
            bytes: 4 + 2 + 3 + 5,
            blobs: 4,
            versions: 1,
            held_bytes: 5,
            history_bytes: 2,
            measured: u.measured,
        };
        assert_eq!(u, want);
        assert_eq!(e.usage(&r).unwrap(), Some(want), "measured again");

        // Another repository holding the same blob counts it too.
        let o = repo(&e, "other", Kind::Hosted, json!({}));
        commit(&e, &o, &[("a_1", Some(&blob(&o, "aaaa", json!({}))))]);
        let u = e.measure(&o).unwrap();
        assert_eq!((u.bytes, u.blobs), (4, 1));
        assert_eq!(e.measure(&r).unwrap().bytes, 14);

        // Mirrors are not measured here; a deleted repository's measure
        // is not kept, and its row went with it.
        let m = repo(&e, "mir", Kind::Mirror, json!({}));
        assert!(matches!(e.measure(&m), Err(Error::Invalid(_))));
        e.delete_repo("other").unwrap();
        assert_eq!(e.measure(&o).unwrap().bytes, 0);
        assert_eq!(e.usage(&o).unwrap(), None);
    }

    /// An image's manifests name their layers, which no leaf is: each
    /// counts once, by its file's size, also where two manifests name it
    /// or a leaf is the same blob (by that leaf's size); a layer not in
    /// the store counts nothing. Held, a manifest's layers are the held
    /// change's.
    #[test]
    fn layers_count_once_by_their_size_in_the_store() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        let r = repo(&e, "img", Kind::Hosted, json!({}));
        let put = |body: &str| r.store().put_bytes(body.as_bytes()).unwrap();
        let (config, _) = put("{}");
        let (l1, _) = put("layer one");
        let (l2, _) = put("layer two!!");
        let (lost, _) = put("a layer lost since");
        let refs = |ds: &[&Digest]| json!({"refs": ds.iter().map(|d| d.hex()).collect::<Vec<_>>()});
        let m1 = blob(&r, "manifest one", refs(&[&config, &l1, &l2, &lost]));
        let m2 = blob(&r, "manifest 2", refs(&[&config, &l2]));
        let raw = blob(&r, "layer one", json!({}));
        commit(&e, &r, &[("hello/m_1", Some(&m1))]);
        commit(&e, &r, &[("hello/m_2", Some(&m2)), ("raw/l_1", Some(&raw))]);
        r.store().remove(&lost).unwrap();
        let u = e.measure(&r).unwrap();
        // The manifests (12 and 10 bytes), the config (2) and the layers
        // (9 and 11).
        assert_eq!((u.bytes, u.blobs), (12 + 10 + 2 + 9 + 11, 5));
        assert_eq!((u.held_bytes, u.history_bytes), (0, 0));

        let (l3, _) = put("layer three");
        let m3 = blob(&r, "manifest three", refs(&[&config, &l3]));
        hold(&e, &r, &[("hello/m_3", &m3)]);
        let u = e.measure(&r).unwrap();
        assert_eq!(u.held_bytes, 14 + 11);
        assert_eq!(u.bytes, 44 + 14 + 11);
    }
}
