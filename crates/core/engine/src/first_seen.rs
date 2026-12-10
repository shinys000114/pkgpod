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
//! finds); else from when the proxy saw it. A mirror writes none. Rows stay when a proxy's cache is emptied (its
//! upstream changed, its rows evicted) and go with their repository.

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

impl Engine {
    /// Records that repository `repo` (by id) has seen `versions` of
    /// package `name` in a metadata document, each with the upstream's
    /// publish time where the document gives one: those it had not seen
    /// are written (the first sight stays). How many were new.
    pub fn saw_versions(
        &self,
        repo: i64,
        name: &str,
        versions: &[(String, Option<i64>)],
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
                let since = upstream.unwrap_or(if first { 0 } else { at });
                n += ins.execute(params![repo, name, v, at, since])?;
            }
            Ok(n)
        })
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
        assert_eq!(e.saw_versions(7, "left-pad", &[]).unwrap(), 0);
        let n = e
            .saw_versions(7, "left-pad", &[v("1.0.0", None), v("1.1.0", Some(500))])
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
            )
            .unwrap();
        assert_eq!(n, 2);
        let got = e.first_seen(7, "left-pad").unwrap();
        assert_eq!(got.len(), 4);
        assert_eq!(got["1.0.0"].since, 0, "its first sight stays");
        assert!(got["1.2.0"].since >= at, "when it was seen");
        assert_eq!(got["1.2.0"].since, got["1.2.0"].at);
        assert_eq!(got["2.0.0"].since, 900);
        e.saw_versions(7, "acme", &[v("1.0.0", None)]).unwrap();
        assert_eq!(e.first_seen(7, "acme").unwrap()["1.0.0"].since, 0);
        assert!(e.first_seen(7, "nope").unwrap().is_empty());
        let err = e.saw_versions(8, "acme", &[v("1.0.0", None)]).unwrap_err();
        assert!(matches!(err, Error::NotFound(_)), "{err}");
    }
}
