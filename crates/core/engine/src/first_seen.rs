// SPDX-License-Identifier: AGPL-3.0-only

//! When the server first saw each version of a repository's packages
//! (the `first_seen` table), and when a cooldown counts from.
//!
//! A hosted repository's rows are written as its versions are
//! committed: a package version's first commit, whatever comes of it
//! after (a yank, a removal), until a cleanup or a removal (the API's,
//! a client's delete) takes the package's last version: then its rows
//! go. A proxy's are written as it reads its upstream's metadata
//! ([`Engine::saw_versions`]): a cooldown counts from the upstream's
//! publish time where the metadata gives one; else, for a version in
//! the first document the repository got for the name, from 0 (it is
//! old news to everyone, and a new proxy does not hold back all it
//! finds); else from when the proxy saw it. Where the upstream's times
//! are its authors' (go's: a commit's), a version seen after the first
//! document counts from when it was seen at the earliest: an author
//! dates a new version as far back as they like. A mirror writes none.
//! Rows stay when a proxy's cache is emptied (its upstream changed, its
//! rows evicted) and go with their repository.
//!
//! A repository admin opens a version before its cooldown ends
//! ([`Engine::open_early`]): its `since` becomes [`OPENED_EARLY`], a
//! time before every other, which a cooldown reads as long past.
//!
//! A proxy that fetched a package's file by its version without
//! reading its document (a go module's pinned files) records the name
//! alone ([`Engine::saw_name`]): a row of no version ([`NAME_ONLY`]),
//! which dates none and which [`Engine::first_seen`] leaves out, so a
//! document of the name read after it is its first still. A name a
//! proxy saw so is fetched upstream first as any is.
//!
//! A hosted repository's rows of package versions that no version it
//! keeps holds any more (a files repository's builds, each a version of
//! its file's name, come and go), that have no state and are not in its
//! catalog, are forgotten once a day ([`Engine::forget_first_seen`]):
//! a rollback brings back only what a version kept holds, and that row
//! stays.

use std::collections::{BTreeMap, HashSet};

use pkgpod_base::{Digest, now};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::tree::{Entry, Objects};
use crate::{Engine, Error, Format, Kind, RepoInfo, Result};

/// When a package version was first seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FirstSeen {
    /// When this server first saw it.
    pub at: i64,
    /// When a cooldown counts from.
    pub since: i64,
}

/// The `since` of a version a repository admin opened before its
/// cooldown ended ([`Engine::open_early`]): before every time, so old to
/// any cooldown, and told apart from a first document's 0 (a go proxy
/// reads the time a version's `.info` says for those).
pub const OPENED_EARLY: i64 = -1;

/// The version of a row that says a package's name alone was seen
/// ([`Engine::saw_name`]).
pub const NAME_ONLY: &str = "";

impl FirstSeen {
    /// Whether a repository admin opened it before its cooldown ended.
    pub fn opened_early(&self) -> bool {
        self.since == OPENED_EARLY
    }
}

impl Engine {
    /// Records that repository `repo` (by id) has seen `versions` of
    /// package `name` in a metadata document, each with the upstream's
    /// publish time where the document gives one (`authored`: its
    /// authors' time, not the upstream's own, which counts in the
    /// name's first document alone): those it had not seen are written
    /// (the first sight stays). How many were new.
    pub fn saw_versions(
        &self,
        repo: i64,
        name: &str,
        versions: &[(String, Option<i64>)],
        authored: bool,
    ) -> Result<usize> {
        if versions.is_empty() {
            return Ok(0);
        }
        let at = now();
        self.db().write(|tx| {
            let found = tx
                .query_row("SELECT 1 FROM repos WHERE id = ?1", [repo], |_| Ok(()))
                .optional()?;
            if found.is_none() {
                return Err(Error::NotFound(format!("no repository of id {repo}")));
            }
            // In the transaction that writes them: of two documents
            // read at once, one is the first. A sight of the name alone
            // dates none.
            let first = !tx
                .prepare_cached(
                    "SELECT 1 FROM first_seen WHERE repo = ?1 AND name = ?2 AND version != ?3",
                )?
                .exists(params![repo, name, NAME_ONLY])?;
            let mut ins = tx.prepare_cached(
                "INSERT OR IGNORE INTO first_seen (repo, name, version, at, since)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            let mut n = 0;
            for (v, upstream) in versions {
                let since = match (*upstream, first) {
                    (Some(t), false) if authored => t.max(at),
                    (Some(t), _) => t,
                    (None, true) => 0,
                    (None, false) => at,
                };
                n += ins.execute(params![repo, name, v, at, since])?;
            }
            Ok(n)
        })
    }

    /// Opens version `version` of package `name` of repository `repo`
    /// (by id) before its cooldown ends: its `since` becomes
    /// [`OPENED_EARLY`]. Whether it had a row not opened so already. A
    /// version not seen gets none: a row of a name not seen would make
    /// the next document of it no baseline.
    pub fn open_early(&self, repo: i64, name: &str, version: &str) -> Result<bool> {
        let n = self.db().write(|tx| {
            tx.execute(
                "UPDATE first_seen SET since = ?4
                 WHERE repo = ?1 AND name = ?2 AND version = ?3 AND since != ?4",
                params![repo, name, version, OPENED_EARLY],
            )
        })?;
        Ok(n > 0)
    }

    /// Records that repository `repo` (by id) saw package `name`, where
    /// it has no sight of it yet: a row of the name alone
    /// ([`NAME_ONLY`]), which dates no version. Read first, so a name
    /// seen is written no more. Whether it was written.
    pub fn saw_name(&self, repo: i64, name: &str) -> Result<bool> {
        const SEEN: &str = "SELECT 1 FROM first_seen WHERE repo = ?1 AND name = ?2";
        if self
            .db()
            .read(|c| c.prepare_cached(SEEN)?.exists(params![repo, name]))?
        {
            return Ok(false);
        }
        let n = self.db().write(|tx| {
            if tx
                .query_row("SELECT 1 FROM repos WHERE id = ?1", [repo], |_| Ok(()))
                .optional()?
                .is_none()
            {
                return Err(Error::NotFound(format!("no repository of id {repo}")));
            }
            // Written meanwhile: not again.
            if tx.prepare_cached(SEEN)?.exists(params![repo, name])? {
                return Ok(0);
            }
            Ok(tx.execute(
                "INSERT INTO first_seen (repo, name, version, at, since)
                 VALUES (?1, ?2, ?3, ?4, ?4)",
                params![repo, name, NAME_ONLY, now()],
            )?)
        })?;
        Ok(n > 0)
    }

    /// When repository `repo` (by id) first saw each version of package
    /// `name`, by version (a sight of the name alone is none).
    pub fn first_seen(&self, repo: i64, name: &str) -> Result<BTreeMap<String, FirstSeen>> {
        Ok(self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT version, at, since FROM first_seen
                 WHERE repo = ?1 AND name = ?2 AND version != ?3",
            )?;
            st.query_map(params![repo, name, NAME_ONLY], |r| {
                Ok((
                    r.get(0)?,
                    FirstSeen {
                        at: r.get(1)?,
                        since: r.get(2)?,
                    },
                ))
            })?
            .collect::<rusqlite::Result<BTreeMap<_, _>>>()
        })?)
    }
}

/// Takes from `want` each package version (name, version) of `f`'s
/// catalog under tree `id` (at `prefix`), walking each tree at a path
/// once (`walked`: one versions share is walked once), until `want` is
/// empty.
fn held_under(
    objs: &Objects,
    f: &dyn Format,
    id: &Digest,
    prefix: &str,
    walked: &mut HashSet<(Digest, String)>,
    want: &mut HashSet<(String, String)>,
) -> Result<()> {
    if want.is_empty() || !walked.insert((*id, prefix.to_string())) {
        return Ok(());
    }
    for (name, e) in objs.get(id)?.iter() {
        let p = match prefix {
            "" => name.clone(),
            _ => format!("{prefix}/{name}"),
        };
        match e {
            Entry::Dir { id } => held_under(objs, f, id, &p, walked, want)?,
            e => {
                if let Some(it) = f.catalog(&p, e) {
                    want.remove(&(it.name, it.version));
                }
            }
        }
    }
    Ok(())
}

impl Engine {
    /// Forgets hosted repository `r`'s first sights, written before
    /// `before` (when the caller began: a commit made meanwhile writes
    /// its own), of the package versions nothing it keeps needs: in no
    /// version it keeps (current, labelled, kept by retention: what a
    /// rollback brings back), with no state, and not in its catalog as
    /// they go. How many went; another kind of repository's, none.
    pub fn forget_first_seen(&self, r: &RepoInfo, before: i64) -> Result<usize> {
        if r.kind != Kind::Hosted {
            return Ok(0);
        }
        let started = before;
        // What no row of its own needs now: few, read before the
        // versions are walked for them.
        const UNNEEDED: &str = "f.repo = ?1 AND f.at < ?2
            AND NOT EXISTS (SELECT 1 FROM catalog c
                            WHERE c.repo = ?1 AND c.name = f.name AND c.version = f.version)
            AND NOT EXISTS (SELECT 1 FROM pkg_state s
                            WHERE s.repo = ?1 AND s.name = f.name AND s.version = f.version)";
        let mut want: HashSet<(String, String)> = self.db().read(|c| {
            let mut st = c.prepare(&format!(
                "SELECT f.name, f.version FROM first_seen f WHERE {UNNEEDED}"
            ))?;
            st.query_map(params![r.id, started], |x| Ok((x.get(0)?, x.get(1)?)))?
                .collect::<rusqlite::Result<HashSet<_>>>()
        })?;
        if want.is_empty() {
            return Ok(0);
        }
        let f = self.format(&r.format)?;
        let mut walked = HashSet::new();
        for v in self.versions(&r.name)? {
            held_under(
                self.objects(),
                f.as_ref(),
                &v.root,
                "",
                &mut walked,
                &mut want,
            )?;
        }
        if want.is_empty() {
            return Ok(0);
        }
        Ok(self.db().write(|tx| {
            let mut st = tx.prepare(&format!(
                "DELETE FROM first_seen AS f
                 WHERE f.name = ?3 AND f.version = ?4 AND {UNNEEDED}"
            ))?;
            let mut n = 0;
            for (name, version) in &want {
                n += st.execute(params![r.id, started, name, version])?;
            }
            Ok::<_, rusqlite::Error>(n)
        })?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::tests::{engine, row};

    /// The first document of a name is a baseline: a version in it
    /// counts from its upstream time, or 0; one seen later from the
    /// upstream time, or when it was seen. A version seen again keeps
    /// its first sight; another name has a baseline of its own.
    #[test]
    fn first_seen_baseline_then_new_versions() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        row(&e, 7, "proxy");
        let v = |s: &str, t: Option<i64>| (s.to_string(), t);
        assert_eq!(e.saw_versions(7, "left-pad", &[], false).unwrap(), 0);
        let n = e
            .saw_versions(
                7,
                "left-pad",
                &[v("1.0.0", None), v("1.1.0", Some(500))],
                false,
            )
            .unwrap();
        assert_eq!(n, 2);
        let got = e.first_seen(7, "left-pad").unwrap();
        let at = got["1.0.0"].at;
        assert!(at > 0);
        assert_eq!(got["1.0.0"].since, 0, "a baseline");
        assert_eq!(got["1.1.0"].since, 500, "the upstream's time");
        let n = e
            .saw_versions(
                7,
                "left-pad",
                &[v("1.0.0", Some(9)), v("1.2.0", None), v("2.0.0", Some(900))],
                false,
            )
            .unwrap();
        assert_eq!(n, 2);
        let got = e.first_seen(7, "left-pad").unwrap();
        assert_eq!(got.len(), 4);
        assert_eq!(got["1.0.0"].since, 0, "its first sight stays");
        assert!(got["1.2.0"].since >= at, "when it was seen");
        assert_eq!(got["1.2.0"].since, got["1.2.0"].at);
        assert_eq!(got["2.0.0"].since, 900);
        e.saw_versions(7, "acme", &[v("1.0.0", None)], false)
            .unwrap();
        assert_eq!(e.first_seen(7, "acme").unwrap()["1.0.0"].since, 0);
        assert!(e.first_seen(7, "nope").unwrap().is_empty());
        let err = e
            .saw_versions(8, "acme", &[v("1.0.0", None)], false)
            .unwrap_err();
        assert!(matches!(err, Error::NotFound(_)), "{err}");
    }

    /// A sight of a name alone is written once, where the name has none,
    /// and dates no version: it is no version's sight, and the name's
    /// first document read after it is its baseline still.
    #[test]
    fn first_seen_of_a_name_alone_dates_no_version() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        row(&e, 7, "proxy");
        assert!(e.saw_name(7, "example.com/pinned").unwrap());
        assert!(!e.saw_name(7, "example.com/pinned").unwrap());
        assert!(e.first_seen(7, "example.com/pinned").unwrap().is_empty());
        let one = [("v1.0.0".to_string(), None)];
        assert_eq!(
            e.saw_versions(7, "example.com/pinned", &one, true).unwrap(),
            1
        );
        let got = e.first_seen(7, "example.com/pinned").unwrap();
        assert_eq!(got.keys().collect::<Vec<_>>(), ["v1.0.0"]);
        assert_eq!(got["v1.0.0"].since, 0, "a baseline");
        // A name with sights gets none of its own.
        e.saw_versions(7, "acme", &one, false).unwrap();
        assert!(!e.saw_name(7, "acme").unwrap());
        let err = e.saw_name(8, "acme").unwrap_err();
        assert!(matches!(err, Error::NotFound(_)), "{err}");
    }

    /// An authored time (go's) counts in the name's first document; a
    /// version seen after it counts from when it was seen at the
    /// earliest, however far back its author dates it, or from its time
    /// where that is later.
    #[test]
    fn first_seen_authored_times_count_in_the_first_document_alone() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        row(&e, 7, "proxy");
        let v = |s: &str, t: Option<i64>| (s.to_string(), t);
        let m = "example.com/hello";
        e.saw_versions(7, m, &[v("v1.0.0", Some(500)), v("v1.1.0", None)], true)
            .unwrap();
        let got = e.first_seen(7, m).unwrap();
        assert_eq!((got["v1.0.0"].since, got["v1.1.0"].since), (500, 0));
        let later = now() + 86_400;
        e.saw_versions(
            7,
            m,
            &[v("v2.0.0", Some(500)), v("v3.0.0", Some(later))],
            true,
        )
        .unwrap();
        let got = e.first_seen(7, m).unwrap();
        assert_eq!(
            got["v2.0.0"].since, got["v2.0.0"].at,
            "not before it was seen"
        );
        assert!(got["v2.0.0"].at >= got["v1.0.0"].at);
        assert_eq!(got["v3.0.0"].since, later);
    }

    /// Leaves `<name>_<version>`.
    struct Toy;

    impl Format for Toy {
        fn id(&self) -> &'static str {
            "toy"
        }
        fn title(&self) -> &'static str {
            "Toy"
        }
        fn kinds(&self) -> &'static [Kind] {
            &[Kind::Hosted]
        }
        fn catalog(&self, path: &str, _: &Entry) -> Option<crate::Item> {
            let (name, version) = path.rsplit('/').next()?.split_once('_')?;
            Some(crate::Item {
                name: name.into(),
                version: version.into(),
                extra: String::new(),
            })
        }
        fn name_key(&self, name: &str) -> Option<String> {
            Some(name.to_ascii_lowercase())
        }
    }

    /// A hosted repository's first sights of the versions no version it
    /// keeps holds go, written before the time given; those a version
    /// kept (a labelled one) holds, those with a state, and the current
    /// version's (as it spells them) stay, as a proxy's all do. The
    /// names it published stay its own.
    #[test]
    fn forget_first_seen_no_version_kept_needs() {
        use std::sync::Arc;
        let d = tempfile::tempdir().unwrap();
        let db = Arc::new(pkgpod_base::db::Db::open(&d.path().join("pkgpod.db")).unwrap());
        let e = Engine::open(
            db,
            &d.path().join("main"),
            vec![Arc::new(Toy)],
            Arc::new(crate::format::NoSigner),
        )
        .unwrap();
        let n = crate::NewRepo {
            name: "acme".into(),
            format: "toy".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: serde_json::json!({"keep_versions": 0, "keep_days": 0}),
        };
        let r = e.create_repo(n, "test").unwrap();
        let put = |paths: &[&str], gone: &[&str]| {
            e.change(&r, "dev", |cx, ed| {
                ed.set_origin(crate::Origin::Upload);
                for p in paths {
                    let (sha, size) = cx.store.put_bytes(p.as_bytes())?;
                    ed.put(p, Entry::blob(sha, size, serde_json::Value::Null))?;
                }
                for p in gone {
                    ed.remove(p)?;
                }
                Ok("put".to_string())
            })
            .unwrap();
        };
        put(&["p/hello_1", "p/held_1", "p/lab_1", "p/Shout_1"], &[]);
        let seq = e.current(&e.repo("acme").unwrap()).unwrap().unwrap().seq;
        e.label("acme", "lts", Some(seq), "", false, "admin")
            .unwrap();
        put(&["p/hello_2"], &["p/hello_1", "p/held_1"]);
        put(&[], &["p/lab_1"]);
        e.set_state(r.id, "held", "1", Some(crate::State::Hidden), "", "admin")
            .unwrap();
        let versions =
            |name: &str| -> Vec<String> { e.first_seen(r.id, name).unwrap().into_keys().collect() };
        assert_eq!(versions("hello"), ["1", "2"]);
        assert_eq!(e.forget_first_seen(&r, 0).unwrap(), 0, "none before 0");
        // Its labelled version holds them still.
        let later = now() + 1;
        assert_eq!(e.forget_first_seen(&r, later).unwrap(), 0);
        e.unlabel("acme", "lts").unwrap();
        e.prune(&r).unwrap();
        assert_eq!(e.forget_first_seen(&r, later).unwrap(), 2);
        assert_eq!(versions("hello"), ["2"]);
        assert!(versions("lab").is_empty());
        assert_eq!(versions("held"), ["1"], "it has a state");
        assert_eq!(versions("Shout"), ["1"]);
        assert_eq!(e.forget_first_seen(&r, later).unwrap(), 0);
        for key in ["lab", "hello", "shout"] {
            assert_eq!(e.published_here("toy", key).unwrap().len(), 1, "{key}");
        }
        // A proxy's stay.
        row(&e, 7, "proxy");
        e.saw_versions(7, "left-pad", &[("1.0.0".into(), None)], false)
            .unwrap();
        let p = e.repo("r7").unwrap();
        assert_eq!(e.forget_first_seen(&p, later).unwrap(), 0);
        assert_eq!(e.first_seen(7, "left-pad").unwrap().len(), 1);
    }

    /// A version opened early keeps its first sight and reads as opened,
    /// once; seen again, it stays opened. A version not seen, of a name
    /// seen or not, gets no row.
    #[test]
    fn open_early_marks_a_seen_version_only() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        row(&e, 7, "proxy");
        let v = |s: &str, t: Option<i64>| (s.to_string(), t);
        e.saw_versions(7, "left-pad", &[v("1.0.0", None)], false)
            .unwrap();
        e.saw_versions(7, "left-pad", &[v("2.0.0", None)], false)
            .unwrap();
        let before = e.first_seen(7, "left-pad").unwrap()["2.0.0"];
        assert!(!before.opened_early());
        assert!(e.open_early(7, "left-pad", "2.0.0").unwrap());
        assert!(!e.open_early(7, "left-pad", "2.0.0").unwrap(), "once");
        let got = e.first_seen(7, "left-pad").unwrap();
        assert!(got["2.0.0"].opened_early());
        assert_eq!(got["2.0.0"].at, before.at, "its first sight stays");
        assert!(!got["1.0.0"].opened_early());
        e.saw_versions(7, "left-pad", &[v("2.0.0", Some(900))], false)
            .unwrap();
        assert!(e.first_seen(7, "left-pad").unwrap()["2.0.0"].opened_early());
        assert!(!e.open_early(7, "left-pad", "3.0.0").unwrap());
        assert!(!e.open_early(7, "acme", "1.0.0").unwrap());
        assert_eq!(e.first_seen(7, "left-pad").unwrap().len(), 2);
        assert!(e.first_seen(7, "acme").unwrap().is_empty());
    }
}
