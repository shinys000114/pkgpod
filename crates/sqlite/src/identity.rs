// SPDX-License-Identifier: AGPL-3.0-only
//! Identity changes and their authority checks use one SQLite transaction.
//! Password hashing and token generation belong to the application layer.

mod accounts;
mod credentials;
mod passkeys;
#[cfg(test)]
mod tests;

use crate::{Database, Head, access, storage};
use pkgpod_model::{
    Access, Actor, Error, Grant, Identity, Result, Session, Team, TokenInfo, TokenInput, User,
};
use rusqlite::{Connection, OptionalExtension, Params, Row, params};

fn list<T>(
    db: &Connection,
    sql: &str,
    args: impl Params,
    map: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    db.prepare_cached(sql)
        .map_err(storage)?
        .query_map(args, map)
        .map_err(storage)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(storage)
}

fn unbound(actor: &Actor) -> Result<()> {
    match actor {
        Actor::Development => Ok(()),
        Actor::Session(_) => Err(Error::Forbidden),
    }
}

impl Identity for Database {
    fn initialized(&self) -> Result<bool> {
        self.read(access::initialized)
    }

    fn initialize(&self, name: &str, password_hash: &str) -> Result<()> {
        unbound(&self.actor)?;
        self.write(|db| {
            if access::initialized(db)? {
                return Err(Error::Exists);
            }
            accounts::add_user(db, name, password_hash, true).map(|_| ())
        })
    }

    fn password_hash(&self, name: &str) -> Result<Option<String>> {
        unbound(&self.actor)?;
        self.read(|db| {
            db.query_row(
                "SELECT password_hash FROM users WHERE name = ?1 AND enabled",
                [name],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)
        })
    }

    fn login(
        &self,
        name: &str,
        verified_hash: &str,
        digest: &str,
        ttl_seconds: u32,
    ) -> Result<i64> {
        unbound(&self.actor)?;
        self.write(|db| credentials::login(db, name, verified_hash, digest, ttl_seconds))
    }

    fn logout(&self) -> Result<()> {
        self.write(|db| {
            access::identify(db, &self.actor)?;
            if let Actor::Session(digest) = &self.actor {
                db.execute("DELETE FROM sessions WHERE digest = ?1", [digest])
                    .map_err(storage)?;
            }
            Ok(())
        })
    }

    fn me(&self) -> Result<Session> {
        self.read(|db| access::session(db, &self.actor))
    }

    fn users(&self) -> Result<Vec<User>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            list(
                db,
                "SELECT name, admin, enabled FROM users ORDER BY name",
                [],
                accounts::user,
            )
        })
    }

    fn create_user(&self, name: &str, password_hash: &str, admin: bool) -> Result<User> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            // Only the explicit setup operation may create the first admin.
            if matches!(self.actor, Actor::Development) {
                return Err(Error::Forbidden);
            }
            accounts::add_user(db, name, password_hash, admin)
        })
    }

    fn set_enabled(&self, name: &str, enabled: bool) -> Result<User> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            accounts::set_enabled(db, name, enabled)
        })
    }

    fn teams(&self) -> Result<Vec<Team>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            accounts::teams(db)
        })
    }

    fn create_team(&self, name: &str) -> Result<Team> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            accounts::add_team(db, name)
        })
    }

    fn set_members(&self, name: &str, members: &[String]) -> Result<Team> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            accounts::set_members(db, name, members)
        })
    }

    fn access(&self, repo: &str) -> Result<Access> {
        self.read(|db| Head::authorized(db, &self.actor, repo).map(|(_, rights)| rights))
    }

    fn grants(&self, repo: &str) -> Result<Vec<Grant>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            accounts::grants(db, Head::lookup(db, repo)?.id)
        })
    }

    fn set_grants(&self, repo: &str, grants: &[Grant]) -> Result<Vec<Grant>> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            let id = Head::lookup(db, repo)?.id;
            crate::groups::require_regular(db, id)?;
            if grants.iter().any(|grant| grant.role != "reader")
                && crate::sources::is_source(db, id)?
            {
                return Err(Error::Forbidden);
            }
            accounts::set_grants(db, id, grants)
        })
    }

    fn set_policy(&self, repo: &str, required: bool) -> Result<Access> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            let id = Head::lookup(db, repo)?.id;
            crate::groups::require_regular(db, id)?;
            if crate::sources::is_source(db, id)? {
                return Err(Error::Forbidden);
            }
            // A -> B -> A is a new policy. Repeating the same PUT is not.
            db.execute(
                "UPDATE repositories SET approval_required = ?2,
                    policy_revision = policy_revision + 1
                 WHERE id = ?1 AND approval_required <> ?2",
                params![id, required],
            )
            .map_err(storage)?;
            access::effective(db, &self.actor, id)
        })
    }

    fn tokens(&self) -> Result<Vec<TokenInfo>> {
        self.read(|db| {
            let owner = access::token_owner(db, &self.actor)?;
            credentials::tokens(db, &owner)
        })
    }

    fn issue_token(&self, input: &TokenInput, digest: &str) -> Result<i64> {
        self.write(|db| {
            let owner = access::token_owner(db, &self.actor)?;
            credentials::issue(db, &owner, input, digest)
        })
    }

    fn revoke_token(&self, id: &str) -> Result<()> {
        self.write(|db| {
            let owner = access::token_owner(db, &self.actor)?;
            let count = db
                .execute(
                    "DELETE FROM sessions WHERE owner = ?1 AND token_id = ?2",
                    params![owner, id],
                )
                .map_err(storage)?;
            if count == 0 {
                Err(Error::NotFound)
            } else {
                Ok(())
            }
        })
    }
}
