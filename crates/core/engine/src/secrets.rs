// SPDX-License-Identifier: AGPL-3.0-only

//! What a proxy logs in to its upstream with: per repository and origin
//! (`scheme://host[:port]`, the upstream's), a Basic or Bearer secret.
//!
//! The engine keeps the value sealed and never looks inside it: the
//! server seals it with its own key, bound to the row's repository,
//! origin and kind, and opens it for a fetch from that origin. A read
//! of the rows shows the origin, the kind, who set it and when. The
//! rows go with their repository.

use std::fmt;

use pkgpod_base::now;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::{Engine, Error, Result};

/// How a secret is sent: `Authorization: Basic` (a user and a
/// password) or `Authorization: Bearer` (a token).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretKind {
    Basic,
    Bearer,
}

impl SecretKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SecretKind::Basic => "basic",
            SecretKind::Bearer => "bearer",
        }
    }

    pub fn parse(s: &str) -> Result<SecretKind> {
        match s {
            "basic" => Ok(SecretKind::Basic),
            "bearer" => Ok(SecretKind::Bearer),
            _ => Err(Error::Invalid(format!(
                "a secret's kind is basic or bearer, not {s:?}"
            ))),
        }
    }
}

impl fmt::Display for SecretKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A secret as a read shows it: not its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretRow {
    pub origin: String,
    pub kind: SecretKind,
    /// Who set it.
    pub actor: String,
    /// When (seconds).
    pub updated: i64,
}

/// A secret's sealed value and its kind.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed {
    pub kind: SecretKind,
    pub sealed: Vec<u8>,
}

impl fmt::Debug for Sealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sealed({}, {} bytes)", self.kind, self.sealed.len())
    }
}

fn kind_of(s: String) -> rusqlite::Result<SecretKind> {
    SecretKind::parse(&s).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })
}

impl Engine {
    /// Sets repository `repo`'s secret for `origin` (in place of one it
    /// had there), sealed by the caller.
    pub fn set_upstream_secret(
        &self,
        repo: i64,
        origin: &str,
        kind: SecretKind,
        sealed: &[u8],
        actor: &str,
    ) -> Result<SecretRow> {
        let updated = now();
        let n = self.db().write(|tx| {
            tx.execute(
                "INSERT INTO upstream_secrets (repo, origin, kind, secret, updated, actor)
                 SELECT id, ?2, ?3, ?4, ?5, ?6 FROM repos WHERE id = ?1
                 ON CONFLICT (repo, origin) DO UPDATE SET kind = excluded.kind,
                     secret = excluded.secret, updated = excluded.updated,
                     actor = excluded.actor",
                params![repo, origin, kind.as_str(), sealed, updated, actor],
            )
        })?;
        if n == 0 {
            return Err(Error::NotFound(format!("no repository of id {repo}")));
        }
        Ok(SecretRow {
            origin: origin.to_string(),
            kind,
            actor: actor.to_string(),
            updated,
        })
    }

    /// Repository `repo`'s secrets, by origin.
    pub fn upstream_secrets(&self, repo: i64) -> Result<Vec<SecretRow>> {
        Ok(self.db().read(|c| {
            let mut st = c.prepare(
                "SELECT origin, kind, actor, updated FROM upstream_secrets
                 WHERE repo = ?1 ORDER BY origin",
            )?;
            st.query_map([repo], |r| {
                Ok(SecretRow {
                    origin: r.get(0)?,
                    kind: kind_of(r.get(1)?)?,
                    actor: r.get(2)?,
                    updated: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }

    /// Repository `repo`'s secret for `origin`, sealed, if it has one.
    pub fn sealed_upstream_secret(&self, repo: i64, origin: &str) -> Result<Option<Sealed>> {
        Ok(self.db().read(|c| {
            c.query_row(
                "SELECT kind, secret FROM upstream_secrets WHERE repo = ?1 AND origin = ?2",
                params![repo, origin],
                |r| {
                    Ok(Sealed {
                        kind: kind_of(r.get(0)?)?,
                        sealed: r.get(1)?,
                    })
                },
            )
            .optional()
        })?)
    }

    /// Removes repository `repo`'s secret for `origin`: whether it had
    /// one.
    pub fn remove_upstream_secret(&self, repo: i64, origin: &str) -> Result<bool> {
        let n = self.db().write(|tx| {
            tx.execute(
                "DELETE FROM upstream_secrets WHERE repo = ?1 AND origin = ?2",
                params![repo, origin],
            )
        })?;
        Ok(n > 0)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pkgpod_base::db::Db;

    use super::*;
    use crate::format::NoSigner;

    fn engine(dir: &std::path::Path) -> Engine {
        let db = Arc::new(Db::open(&dir.join("pkgpod.db")).unwrap());
        Engine::open(db, &dir.join("main"), vec![], Arc::new(NoSigner)).unwrap()
    }

    /// Rows by repository and origin: set again in place, read without
    /// their value, removed one at a time; none for a repository not
    /// there.
    #[test]
    fn secret_rows_by_repository_and_origin() {
        let d = tempfile::tempdir().unwrap();
        let e = engine(d.path());
        e.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO repos (id, name, format, kind, storage, settings, created)
                     VALUES (7, 'px', 'toy', 'proxy', 'main', '{}', 0)",
                    [],
                )
            })
            .unwrap();
        let a = "https://up.example.org";
        let b = "https://other.example.org:8443";
        e.set_upstream_secret(7, a, SecretKind::Basic, b"one", "admin")
            .unwrap();
        e.set_upstream_secret(7, b, SecretKind::Bearer, b"two", "dev")
            .unwrap();
        let row = e
            .set_upstream_secret(7, a, SecretKind::Bearer, b"three", "dev")
            .unwrap();
        assert_eq!((row.origin.as_str(), row.kind), (a, SecretKind::Bearer));
        let rows = e.upstream_secrets(7).unwrap();
        let seen: Vec<(&str, SecretKind, &str)> = rows
            .iter()
            .map(|r| (r.origin.as_str(), r.kind, r.actor.as_str()))
            .collect();
        assert_eq!(
            seen,
            [
                (b, SecretKind::Bearer, "dev"),
                (a, SecretKind::Bearer, "dev")
            ]
        );
        let got = e.sealed_upstream_secret(7, a).unwrap().unwrap();
        assert_eq!(got.sealed, b"three");
        assert_eq!(
            e.sealed_upstream_secret(7, "https://x.example.org")
                .unwrap(),
            None
        );
        assert!(!format!("{got:?}").contains("three"));
        assert!(e.remove_upstream_secret(7, a).unwrap());
        assert!(!e.remove_upstream_secret(7, a).unwrap());
        assert_eq!(e.upstream_secrets(7).unwrap().len(), 1);
        let err = e
            .set_upstream_secret(8, a, SecretKind::Basic, b"x", "admin")
            .unwrap_err();
        assert!(matches!(err, Error::NotFound(_)), "{err}");
    }

    #[test]
    fn secret_kinds_read_back() {
        for k in [SecretKind::Basic, SecretKind::Bearer] {
            assert_eq!(SecretKind::parse(k.as_str()).unwrap(), k);
        }
        let err = SecretKind::parse("digest").unwrap_err().to_string();
        assert!(err.contains("basic or bearer"), "{err}");
    }
}
