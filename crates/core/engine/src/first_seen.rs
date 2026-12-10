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

use std::collections::BTreeMap;

use pkgpod_base::now;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::{Engine, Error, Result};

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
            // read at once, one is the first.
            let first = !tx
                .prepare_cached("SELECT 1 FROM first_seen WHERE repo = ?1 AND name = ?2")?
                .exists(params![repo, name])?;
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

    /// When repository `repo` (by id) first saw each version of package
    /// `name`, by version.
    pub fn first_seen(&self, repo: i64, name: &str) -> Result<BTreeMap<String, FirstSeen>> {
        Ok(self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT version, at, since FROM first_seen WHERE repo = ?1 AND name = ?2",
            )?;
            st.query_map(params![repo, name], |r| {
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
