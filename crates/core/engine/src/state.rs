// SPDX-License-Identifier: AGPL-3.0-only

//! What is not served of a repository: package versions not available
//! (the `pkg_state` table) and blobs redacted (`redactions`).
//!
//! A package version (its name and version as its format's catalog
//! says them) is available unless it has a state: hidden (left out of
//! the indexes, its files still served, as a yank) or quarantined (left
//! out, and its files refused). A blob is redacted where it holds a
//! secret: none of the repository's addresses serves it. Garbage
//! collection keeps a redacted blob, so that it can be looked at.
//!
//! Each change of either raises the repository's state generation in
//! the same transaction ([`Engine::state_generation`]): what a reader
//! keeps of them is good while that is the same. Rows go with their
//! repository.

use std::collections::{HashMap, HashSet};

use pkgpod_base::{Digest, now};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;

use crate::format::RepoInfo;
use crate::tree::Entry;
use crate::{Engine, Error, Result};

/// A package version's state where it is not available.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Left out of the indexes; its files are served.
    Hidden,
    /// Left out of the indexes, and its files refused.
    Quarantined,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Hidden => "hidden",
            State::Quarantined => "quarantined",
        }
    }

    pub fn parse(s: &str) -> Result<State> {
        match s {
            "hidden" => Ok(State::Hidden),
            "quarantined" => Ok(State::Quarantined),
            _ => Err(Error::Invalid(format!(
                "a state is hidden or quarantined, not {s:?}"
            ))),
        }
    }
}

/// The package versions of a repository not available, by (name,
/// version): each one's state and why.
pub type States = HashMap<(String, String), (State, String)>;

/// A package version not available, as its row has it: its state, why,
/// who said so and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StateRow {
    pub name: String,
    pub version: String,
    pub state: State,
    pub reason: String,
    pub actor: String,
    pub at: i64,
}

/// A redacted blob: why, who said so and when; the blob it was redacted
/// with ([`Engine::redact_beside`]), none where it was redacted on its
/// own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Redaction {
    pub sha256: Digest,
    pub reason: String,
    pub actor: String,
    pub at: i64,
    pub beside: Option<Digest>,
}

fn state_of(s: String) -> rusqlite::Result<State> {
    State::parse(&s).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })
}

/// Whether repository `repo` (by id) is there.
fn there(tx: &Transaction, repo: i64) -> Result<()> {
    let found = tx
        .query_row("SELECT 1 FROM repos WHERE id = ?1", [repo], |_| Ok(()))
        .optional()?;
    found.ok_or_else(|| Error::NotFound(format!("no repository of id {repo}")))
}

/// Raises repository `repo`'s state generation.
fn raise(tx: &Transaction, repo: i64) -> rusqlite::Result<usize> {
    tx.execute(
        "UPDATE repos SET state_gen = state_gen + 1 WHERE id = ?1",
        [repo],
    )
}

impl Engine {
    /// Sets package `name`'s version `version` of repository `repo` (by
    /// id) to `state`, or makes it available again (`None`): why
    /// (`reason`), said by `actor`. Whether that changed anything: the
    /// same state again keeps the reason, who and when it has unless
    /// another reason is given.
    pub fn set_state(
        &self,
        repo: i64,
        name: &str,
        version: &str,
        state: Option<State>,
        reason: &str,
        actor: &str,
    ) -> Result<bool> {
        if name.trim().is_empty() {
            return Err(Error::Invalid("a state is of a package's name".into()));
        }
        let at = now();
        self.db().write(|tx| {
            there(tx, repo)?;
            let n = match state {
                Some(s) => tx.execute(
                    "INSERT INTO pkg_state (repo, name, version, state, reason, actor, at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT (repo, name, version) DO UPDATE SET state = excluded.state,
                         reason = excluded.reason, actor = excluded.actor, at = excluded.at
                     WHERE state != excluded.state OR reason != excluded.reason",
                    params![repo, name, version, s.as_str(), reason, actor, at],
                )?,
                None => tx.execute(
                    "DELETE FROM pkg_state WHERE repo = ?1 AND name = ?2 AND version = ?3",
                    params![repo, name, version],
                )?,
            };
            if n > 0 {
                raise(tx, repo)?;
            }
            Ok(n > 0)
        })
    }

    /// The package versions of repository `repo` (by id) that are not
    /// available: each one's state and why.
    pub fn states(&self, repo: i64) -> Result<States> {
        Ok(self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT name, version, state, reason FROM pkg_state WHERE repo = ?1",
            )?;
            st.query_map([repo], |r| {
                Ok(((r.get(0)?, r.get(1)?), (state_of(r.get(2)?)?, r.get(3)?)))
            })?
            .collect::<rusqlite::Result<States>>()
        })?)
    }

    /// [`Engine::states`] with who set each and when, by name and
    /// version.
    pub fn state_rows(&self, repo: i64) -> Result<Vec<StateRow>> {
        Ok(self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT name, version, state, reason, actor, at FROM pkg_state
                 WHERE repo = ?1 ORDER BY name, version",
            )?;
            st.query_map([repo], |r| {
                Ok(StateRow {
                    name: r.get(0)?,
                    version: r.get(1)?,
                    state: state_of(r.get(2)?)?,
                    reason: r.get(3)?,
                    actor: r.get(4)?,
                    at: r.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }

    /// The paths at which repository `repo` (by id) has held blob
    /// `sha256`, the earliest first, `limit` at most: those of its
    /// served trees ([`crate::seen`]) and of its cache (a proxy's).
    /// None: the repository never named it.
    pub fn blob_paths(&self, repo: i64, sha256: &Digest, limit: usize) -> Result<Vec<String>> {
        Ok(self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT path FROM (
                     SELECT path, added AS t FROM seen WHERE repo = ?1 AND sha256 = ?2
                     UNION
                     SELECT path, fetched AS t FROM cache WHERE repo = ?1 AND sha256 = ?2)
                 GROUP BY path ORDER BY min(t), path LIMIT ?3",
            )?;
            st.query_map(params![repo, sha256, limit as i64], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()
        })?)
    }

    /// Repository `repo`'s state generation (by id): raised with each
    /// change of its package versions' states or of its redactions,
    /// whichever process makes it.
    pub fn state_generation(&self, repo: i64) -> Result<i64> {
        self.db()
            .read(|c| {
                c.query_row("SELECT state_gen FROM repos WHERE id = ?1", [repo], |r| {
                    r.get(0)
                })
                .optional()
            })?
            .ok_or_else(|| Error::NotFound(format!("no repository of id {repo}")))
    }

    /// Redacts blob `sha256` of repository `repo` (by id) on its own:
    /// why (`reason`), said by `actor`. Whether it was not redacted
    /// before; one redacted again takes the reason given, and one
    /// redacted beside another ([`Engine::redact_beside`]) is its own
    /// from then on.
    pub fn redact(&self, repo: i64, sha256: &Digest, reason: &str, actor: &str) -> Result<bool> {
        let at = now();
        // A collection's round marks it, or waits for it: it does not
        // remove the blob it just kept.
        let _gc = self.gc_lock.read().unwrap_or_else(|e| e.into_inner());
        self.db().write(|tx| {
            there(tx, repo)?;
            let was = tx
                .query_row(
                    "SELECT 1 FROM redactions WHERE repo = ?1 AND sha256 = ?2",
                    params![repo, sha256],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            let n = tx.execute(
                "INSERT INTO redactions (repo, sha256, reason, actor, at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (repo, sha256) DO UPDATE SET reason = excluded.reason,
                     actor = excluded.actor, at = excluded.at, beside = NULL
                 WHERE reason != excluded.reason OR beside IS NOT NULL",
                params![repo, sha256, reason, actor, at],
            )?;
            if n > 0 {
                raise(tx, repo)?;
            }
            Ok(!was)
        })
    }

    /// Redacts blob `sha256` of repository `repo` (by id) with blob
    /// `with`, which it is served beside (made from the same upload),
    /// for the same `reason`, said by `actor`, unless it is redacted
    /// already: whether it was not. Serving `with` again may serve it
    /// again; one redacted on its own stays.
    pub fn redact_beside(
        &self,
        repo: i64,
        sha256: &Digest,
        with: &Digest,
        reason: &str,
        actor: &str,
    ) -> Result<bool> {
        let at = now();
        let _gc = self.gc_lock.read().unwrap_or_else(|e| e.into_inner());
        self.db().write(|tx| {
            there(tx, repo)?;
            let n = tx.execute(
                "INSERT INTO redactions (repo, sha256, reason, actor, at, beside)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (repo, sha256) DO NOTHING",
                params![repo, sha256, reason, actor, at, with],
            )?;
            if n > 0 {
                raise(tx, repo)?;
            }
            Ok(n > 0)
        })
    }

    /// Serves blob `sha256` of repository `repo` (by id) again: whether
    /// it was redacted.
    pub fn unredact(&self, repo: i64, sha256: &Digest) -> Result<bool> {
        self.db().write(|tx| {
            let n = tx.execute(
                "DELETE FROM redactions WHERE repo = ?1 AND sha256 = ?2",
                params![repo, sha256],
            )?;
            if n > 0 {
                raise(tx, repo)?;
            }
            Ok(n > 0)
        })
    }

    /// Blob `sha256`'s redaction in repository `repo` (by id), if it is
    /// redacted there.
    pub fn redacted(&self, repo: i64, sha256: &Digest) -> Result<Option<Redaction>> {
        Ok(self.db().read(|c| {
            c.query_row(
                "SELECT reason, actor, at, beside FROM redactions
                 WHERE repo = ?1 AND sha256 = ?2",
                params![repo, sha256],
                |r| {
                    Ok(Redaction {
                        sha256: *sha256,
                        reason: r.get(0)?,
                        actor: r.get(1)?,
                        at: r.get(2)?,
                        beside: r.get(3)?,
                    })
                },
            )
            .optional()
        })?)
    }

    /// Repository `repo`'s redacted blobs (by id), the latest first.
    pub fn redactions(&self, repo: i64) -> Result<Vec<Redaction>> {
        Ok(self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT sha256, reason, actor, at, beside FROM redactions WHERE repo = ?1
                 ORDER BY at DESC, sha256",
            )?;
            st.query_map([repo], |r| {
                Ok(Redaction {
                    sha256: r.get(0)?,
                    reason: r.get(1)?,
                    actor: r.get(2)?,
                    at: r.get(3)?,
                    beside: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }

    /// Every redacted blob, by the storage of its repository: what
    /// garbage collection keeps.
    pub(crate) fn redacted_blobs(&self) -> Result<Vec<(String, Digest)>> {
        Ok(self.db().read(|c| {
            let mut st = c.prepare_cached(
                "SELECT DISTINCT r.storage, x.sha256
                 FROM redactions x JOIN repos r ON r.id = x.repo",
            )?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }
}

// Lane w (P9e): the files of quarantined versions, in every version kept.

/// Blobs of a repository's quarantined package versions, each with its
/// version's name and version ([`Engine::quarantined_files`]).
pub type QuarantinedFiles = HashMap<Digest, (String, String)>;

impl Engine {
    /// Repository `repo`'s (by id) state generation, the number of its
    /// last version made and how many versions it keeps: what is read of
    /// the files of its quarantined versions
    /// ([`Engine::quarantined_files`]) is good while the three are the
    /// same.
    pub fn state_marks(&self, repo: i64) -> Result<(i64, i64, i64)> {
        self.db()
            .read(|c| {
                c.query_row(
                    "SELECT state_gen, last_seq,
                            (SELECT count(*) FROM versions WHERE repo = ?1)
                     FROM repos WHERE id = ?1",
                    [repo],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
            })?
            .ok_or_else(|| Error::NotFound(format!("no repository of id {repo}")))
    }

    /// The blobs of the versions of repository `r` kept now (detached
    /// ones too, which labels serve) that are files of its package
    /// versions `quarantined` (name, version), each with its version:
    /// a leaf of their state trees whose catalog row is of one
    /// ([`crate::Format::catalog`]) or that goes with such a row
    /// ([`crate::Format::file_of`]), and the blobs it references
    /// ([`crate::Format::references`]: a wheel's core metadata, served
    /// beside it; a NuGet package's nuspec). Not a blob that is a file of
    /// a version not quarantined too (an orig tarball two revisions
    /// share). A directory is read once for each path it is at, however
    /// many versions hold it. Blocks.
    pub fn quarantined_files(
        &self,
        r: &RepoInfo,
        quarantined: &HashSet<(String, String)>,
    ) -> Result<QuarantinedFiles> {
        let mut out = QuarantinedFiles::new();
        if quarantined.is_empty() {
            return Ok(out);
        }
        let f = self.format(&r.format)?.clone();
        let store = r.store();
        let roots: Vec<Digest> = self.db().read(|c| {
            let mut st =
                c.prepare_cached("SELECT root FROM versions WHERE repo = ?1 ORDER BY seq")?;
            st.query_map([r.id], |x| x.get(0))?
                .collect::<rusqlite::Result<Vec<Digest>>>()
        })?;
        let objects = self.objects();
        let (mut seen, mut served) = (HashSet::new(), HashSet::new());
        for root in &roots {
            objects.reach_paths(root, &mut seen, &mut |path, e, dir| {
                let Entry::Blob { sha256, .. } = e else {
                    return Ok(());
                };
                let item = match f.catalog(path, e) {
                    Some(it) => Some(it),
                    None => {
                        let failed = std::cell::Cell::new(None);
                        let sibling = |name: &str| match objects.get(dir) {
                            Ok(t) => t.get(name).cloned(),
                            Err(e) => {
                                failed.set(Some(e));
                                None
                            }
                        };
                        let it = f.file_of(path, e, &sibling);
                        if let Some(e) = failed.take() {
                            return Err(e);
                        }
                        it
                    }
                };
                let Some(it) = item else {
                    return Ok(());
                };
                let mut blobs = f.references(e, &store);
                blobs.push(*sha256);
                let key = (it.name, it.version);
                if quarantined.contains(&key) {
                    for d in blobs {
                        out.entry(d).or_insert_with(|| key.clone());
                    }
                } else {
                    served.extend(blobs);
                }
                Ok(())
            })?;
        }
        out.retain(|d, _| !served.contains(d));
        Ok(out)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use pkgpod_base::db::Db;

    use super::*;
    use crate::format::NoSigner;

    pub(crate) fn engine(dir: &std::path::Path) -> Engine {
        let db = Arc::new(Db::open(&dir.join("pkgpod.db")).unwrap());
        Engine::open(db, &dir.join("main"), vec![], Arc::new(NoSigner)).unwrap()
    }

    /// Repository 7, `kind`, of format toy.
    pub(crate) fn row(e: &Engine, id: i64, kind: &str) {
        e.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO repos (id, name, format, kind, storage, settings, created)
                     VALUES (?1, 'r' || ?1, 'toy', ?2, 'main', '{}', 0)",
                    params![id, kind],
                )
            })
            .unwrap();
    }

    /// A version is hidden or quarantined, then available again (no
    /// row); each change raises the generation, the same state again
    /// does not; none of a repository not there.
    #[test]
    fn state_set_read_and_its_generation() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        row(&e, 7, "hosted");
        assert_eq!(e.state_generation(7).unwrap(), 0);
        assert!(e.states(7).unwrap().is_empty());
        let set = |v: &str, s: Option<State>, why: &str| {
            e.set_state(7, "hello", v, s, why, "admin").unwrap()
        };
        assert!(set("1.0.0", Some(State::Hidden), "old"));
        assert!(set("2.0.0", Some(State::Quarantined), "a secret"));
        assert_eq!(e.state_generation(7).unwrap(), 2);
        assert!(!set("1.0.0", Some(State::Hidden), "old"), "the same");
        assert_eq!(e.state_generation(7).unwrap(), 2);
        assert!(set("1.0.0", Some(State::Quarantined), "old"));
        let k = |v: &str| ("hello".to_string(), v.to_string());
        let s = e.states(7).unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s[&k("1.0.0")], (State::Quarantined, "old".to_string()));
        assert_eq!(s[&k("2.0.0")], (State::Quarantined, "a secret".to_string()));
        assert!(set("2.0.0", None, ""));
        assert!(!set("2.0.0", None, ""), "available already");
        assert_eq!(e.states(7).unwrap().len(), 1);
        assert_eq!(e.state_generation(7).unwrap(), 4);
        let err = e
            .set_state(8, "hello", "1.0.0", Some(State::Hidden), "", "admin")
            .unwrap_err();
        assert!(matches!(err, Error::NotFound(_)), "{err}");
        assert!(matches!(e.state_generation(8), Err(Error::NotFound(_))));
        let err = e
            .set_state(7, " ", "1.0.0", Some(State::Hidden), "", "admin")
            .unwrap_err();
        assert!(matches!(err, Error::Invalid(_)), "{err}");
        for st in [State::Hidden, State::Quarantined] {
            assert_eq!(State::parse(st.as_str()).unwrap(), st);
        }
        assert!(State::parse("available").is_err());
    }

    /// A blob is redacted in one repository, not another; redacted
    /// again with another reason, it takes it; unredacted, it is served.
    /// Each change raises the generation.
    #[test]
    fn redaction_of_a_blob_in_a_repository() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        row(&e, 7, "hosted");
        row(&e, 8, "proxy");
        let (a, b) = (Digest::of(b"hello"), Digest::of(b"acme"));
        assert!(e.redact(7, &a, "holds a key", "admin").unwrap());
        assert!(e.redact(7, &b, "", "dev").unwrap());
        assert!(!e.redact(7, &a, "holds a key", "dev").unwrap());
        assert_eq!(e.state_generation(7).unwrap(), 2);
        let got = e.redacted(7, &a).unwrap().unwrap();
        assert_eq!(
            (got.reason.as_str(), got.actor.as_str()),
            ("holds a key", "admin")
        );
        assert_eq!(e.redacted(8, &a).unwrap(), None);
        assert!(!e.redact(7, &a, "holds a token", "dev").unwrap());
        assert_eq!(e.redacted(7, &a).unwrap().unwrap().reason, "holds a token");
        assert_eq!(e.state_generation(7).unwrap(), 3);
        let all: Vec<Digest> = e.redactions(7).unwrap().iter().map(|r| r.sha256).collect();
        assert_eq!(all.len(), 2);
        assert!(all.contains(&a) && all.contains(&b));
        assert!(e.unredact(7, &a).unwrap());
        assert!(!e.unredact(7, &a).unwrap());
        assert_eq!(e.redacted(7, &a).unwrap(), None);
        assert_eq!(e.state_generation(7).unwrap(), 4);
        assert_eq!(e.redacted_blobs().unwrap(), [("main".to_string(), b)]);
        let err = e.redact(9, &a, "", "admin").unwrap_err();
        assert!(matches!(err, Error::NotFound(_)), "{err}");
    }

    /// A blob redacted beside another keeps which; one redacted already
    /// is left as it is; redacted on its own then, it is its own.
    #[test]
    fn redaction_beside_another_blob() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        row(&e, 7, "hosted");
        let (a, b, c) = (Digest::of(b"a"), Digest::of(b"b"), Digest::of(b"c"));
        assert!(e.redact(7, &a, "holds a key", "admin").unwrap());
        assert!(e.redact_beside(7, &b, &a, "holds a key", "admin").unwrap());
        assert!(e.redact(7, &c, "own", "dev").unwrap());
        assert!(!e.redact_beside(7, &c, &a, "holds a key", "admin").unwrap());
        let beside = |x: &Digest| e.redacted(7, x).unwrap().unwrap().beside;
        assert_eq!((beside(&a), beside(&b), beside(&c)), (None, Some(a), None));
        assert_eq!(e.redacted(7, &c).unwrap().unwrap().reason, "own");
        assert_eq!(e.state_generation(7).unwrap(), 3);
        assert!(!e.redact(7, &b, "holds a key", "dev").unwrap());
        assert_eq!(beside(&b), None);
        assert_eq!(e.state_generation(7).unwrap(), 4);
        let listed: Vec<_> = e.redactions(7).unwrap().iter().map(|x| x.beside).collect();
        assert_eq!(listed, [None, None, None]);
    }
}
