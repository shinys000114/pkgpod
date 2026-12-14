// SPDX-License-Identifier: AGPL-3.0-only

//! Repository tokens: a token of no user that reads one repository
//! (`tokens.kind` repo, `user` NULL, `repos` that repository alone),
//! for a machine that only downloads from it. The repository's admins
//! make, list and revoke them. It reads that repository and nothing
//! more: not a group the repository is a member of (a group reads its
//! members with its caller's rights), never writes, administers
//! nothing; a grant counts for it nowhere. It is a [`Scope::publisher`]
//! of role read, which is what a publisher token is held to, and acts
//! as `<name> (repo token)`.

use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use super::{Auth, Caller, Role, Scope, new_token, sha};
use crate::{Error, Result};
use pkgpod_base::now;

/// What follows a repository token's name where it acts (its caller's
/// name, its audit rows' actor).
pub const MARK: &str = " (repo token)";

/// The longest name of a repository token.
const NAME: usize = 64;

/// A repository token, as its repository's admins see it (never its
/// secret).
#[derive(Debug, Clone, Serialize)]
pub struct RepoToken {
    pub id: i64,
    pub name: String,
    pub repo: String,
    pub expires: Option<i64>,
    pub created: i64,
    pub used: Option<i64>,
}

/// The `repos` column of repository `repo`'s tokens.
fn repos_of(repo: &str) -> String {
    serde_json::to_string(&[repo]).expect("list")
}

impl Caller {
    /// Whether the caller is a repository token's.
    pub fn is_repo_token(&self) -> bool {
        self.user.is_none()
            && self
                .scope
                .as_ref()
                .and_then(|s| s.publisher.as_deref())
                .is_some_and(|p| p.ends_with(MARK))
    }
}

impl Auth {
    /// The caller a repository token of secret hash `hash` stands for,
    /// unless it expired by `t`.
    pub(super) fn repo_token(&self, hash: &[u8], t: i64) -> Option<Caller> {
        type Row = (i64, String, String, Option<i64>, Option<i64>);
        let (id, name, repos, expires, used): Row = self
            .db
            .read(|c| {
                c.prepare_cached(
                    "SELECT id, name, repos, expires, used FROM tokens
                     WHERE hash = ?1 AND kind = 'repo' AND user IS NULL
                       AND (expires IS NULL OR expires > ?2)",
                )?
                .query_row(params![hash, t], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })
                .optional()
            })
            .ok()??;
        // "Last used" to the minute, as a user's token.
        if used.is_none_or(|u| u < t - 60) {
            let _ = self.db.try_write(|tx| {
                tx.execute("UPDATE tokens SET used = ?1 WHERE id = ?2", params![t, id])
            });
        }
        Some(Caller {
            user: None,
            scope: Some(Scope {
                repos: serde_json::from_str(&repos).unwrap_or_default(),
                role: Role::Read,
                exchanged: false,
                publisher: Some(format!("{name}{MARK}")),
                expires,
                provenance: None,
                id: None,
                destroy: false,
                made: None,
            }),
        })
    }

    /// Makes a token named `name` that reads repository `repo`, until
    /// `expires` if given: the token (shown once) and its record. Its
    /// name is the repository's one token of that name.
    pub fn create_repo_token(
        &self,
        repo: &str,
        name: &str,
        expires: Option<i64>,
    ) -> Result<(String, RepoToken)> {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::field("name", "a token needs a name"));
        }
        if name.chars().count() > NAME || name.chars().any(char::is_control) {
            return Err(Error::field(
                "name",
                format!("{NAME} characters at most, none a control character"),
            ));
        }
        let repos = repos_of(repo);
        let created = now();
        let made = self.db.write(|tx| {
            let taken = tx
                .query_row(
                    "SELECT 1 FROM tokens WHERE kind = 'repo' AND repos = ?1 AND name = ?2",
                    params![repos, name],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if taken {
                return Ok(None);
            }
            let token = new_token();
            tx.execute(
                "INSERT INTO tokens (user, name, hash, kind, rule, repos, role, expires, created)
                 VALUES (NULL, ?1, ?2, 'repo', NULL, ?3, 'read', ?4, ?5)",
                params![name, sha(&token), repos, expires, created],
            )?;
            Ok::<_, rusqlite::Error>(Some((token, tx.last_insert_rowid())))
        })?;
        let Some((token, id)) = made else {
            return Err(Error::Conflict(format!(
                "{repo} has a token named {name} already"
            )));
        };
        let info = RepoToken {
            id,
            name: name.to_string(),
            repo: repo.to_string(),
            expires,
            created,
            used: None,
        };
        Ok((token, info))
    }

    /// Repository `repo`'s tokens, the oldest first.
    pub fn repo_tokens(&self, repo: &str) -> Result<Vec<RepoToken>> {
        let repos = repos_of(repo);
        Ok(self.db.read(|c| {
            let mut st = c.prepare_cached(
                "SELECT id, name, expires, created, used FROM tokens
                 WHERE kind = 'repo' AND repos = ?1 ORDER BY id",
            )?;
            st.query_map([&repos], |r| {
                Ok(RepoToken {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    repo: repo.to_string(),
                    expires: r.get(2)?,
                    created: r.get(3)?,
                    used: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }

    /// Every repository's tokens (a server admin's list, People), by
    /// repository, the oldest first; none's secret.
    pub fn all_repo_tokens(&self) -> Result<Vec<RepoToken>> {
        Ok(self.db.read(|c| {
            let mut st = c.prepare_cached(
                "SELECT id, name, repos, expires, created, used FROM tokens
                 WHERE kind = 'repo' AND user IS NULL ORDER BY repos, id",
            )?;
            st.query_map([], |r| {
                let repos: String = r.get(2)?;
                let repo = serde_json::from_str::<Vec<String>>(&repos)
                    .ok()
                    .and_then(|v| v.into_iter().next())
                    .unwrap_or_default();
                Ok(RepoToken {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    repo,
                    expires: r.get(3)?,
                    created: r.get(4)?,
                    used: r.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }

    /// Revokes token `id` of repository `repo`: its name, None where the
    /// repository has no such token.
    pub fn revoke_repo_token(&self, repo: &str, id: i64) -> Result<Option<String>> {
        let repos = repos_of(repo);
        Ok(self.db.write(|tx| {
            tx.query_row(
                "DELETE FROM tokens WHERE id = ?1 AND kind = 'repo' AND repos = ?2
                 RETURNING name",
                params![id, repos],
                |r| r.get(0),
            )
            .optional()
        })?)
    }

    /// Lane s (P11a): the id of repository `repo`'s token named `name`
    /// (its one of that name).
    pub fn repo_token_id(&self, repo: &str, name: &str) -> Result<Option<i64>> {
        let repos = repos_of(repo);
        Ok(self.db.read(|c| {
            c.query_row(
                "SELECT id FROM tokens WHERE kind = 'repo' AND repos = ?1 AND name = ?2",
                params![repos, name],
                |r| r.get(0),
            )
            .optional()
        })?)
    }

    /// Drops repository `repo`'s tokens, a repository of that name
    /// deleted or made: one made again under the name is not read by
    /// the old one's tokens.
    pub fn forget_repo_tokens(&self, repo: &str) -> Result<()> {
        let repos = repos_of(repo);
        self.db.write(|tx| {
            tx.execute(
                "DELETE FROM tokens WHERE kind = 'repo' AND repos = ?1",
                [&repos],
            )
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkgpod_proto::Visibility;

    /// A repository token reads its repository and no other, writes
    /// none, is no user and no admin; revoked or expired, it is no
    /// caller. Its names are its repository's own.
    #[test]
    fn a_repo_token_reads_its_repository_only() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let a = &app.auth;
        let (t, info) = a.create_repo_token("hello", "ci", None).unwrap();
        assert_eq!((info.repo.as_str(), info.name.as_str()), ("hello", "ci"));
        let c = a.token(&t).unwrap();
        assert!(c.is_repo_token() && !c.is_anonymous() && !c.is_admin());
        assert_eq!(c.name(), "ci (repo token)");
        assert!(c.user.is_none());
        let private = Visibility::Private;
        assert_eq!(a.role(&c, "hello", private), Some(Role::Read));
        assert_eq!(a.role(&c, "acme", private), None);
        assert_eq!(a.role(&c, "acme", Visibility::Internal), None);
        assert_eq!(a.role(&c, "acme", Visibility::Public), Some(Role::Read));
        assert_eq!(a.fenced_role(&c, "hello", private), Some(Role::Read));

        assert!(matches!(
            a.create_repo_token("hello", "ci", None),
            Err(Error::Conflict(_))
        ));
        a.create_repo_token("acme", "ci", Some(1)).unwrap();
        assert_eq!(a.repo_tokens("hello").unwrap().len(), 1);
        let (late, _) = a.create_repo_token("hello", "late", Some(1)).unwrap();
        assert!(a.token(&late).is_none(), "expired");
        // Not a user's: the user tokens' list leaves it out, and their
        // delete does not take it.
        assert!(a.tokens(None).unwrap().is_empty());
        assert!(a.delete_token(info.id, None).is_err());
        assert_eq!(a.revoke_repo_token("acme", info.id).unwrap(), None);
        assert_eq!(
            a.revoke_repo_token("hello", info.id).unwrap().as_deref(),
            Some("ci")
        );
        assert!(a.token(&t).is_none(), "revoked");
        a.forget_repo_tokens("hello").unwrap();
        assert!(a.repo_tokens("hello").unwrap().is_empty());
        assert_eq!(a.repo_tokens("acme").unwrap().len(), 1);
    }
}
