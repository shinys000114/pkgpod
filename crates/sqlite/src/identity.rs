// SPDX-License-Identifier: AGPL-3.0-only
//! Identity changes and their authority checks use one SQLite transaction.
//! Password hashing and token generation belong to the application layer.

pub(super) mod accounts;
mod credentials;
mod directory;
pub(crate) mod images;
mod passkeys;
mod services;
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
        Actor::Session(_) | Actor::Delegated(_) | Actor::Mcp { .. } => Err(Error::Forbidden),
    }
}

impl Identity for Database {
    fn oci_catalog(&self) -> Result<Vec<String>> {
        self.read(|db| images::catalog(db, &self.actor))
    }

    fn oci_access(&self, repo: &str, image: &str) -> Result<Access> {
        self.read(|db| Ok(images::authorize(db, &self.actor, repo, image)?.2))
    }

    fn oci_snapshot(&self, repo: &str, image: &str) -> Result<pkgpod_model::Snapshot> {
        self.read(|db| images::snapshot(db, &self.actor, repo, image))
    }

    fn oci_blob(&self, repo: &str, image: &str, hash: &str) -> Result<Option<pkgpod_model::Entry>> {
        self.read(|db| images::blob(db, &self.actor, repo, image, hash))
    }

    fn oci_publish(
        &self,
        repo: &str,
        image: &str,
        op: &pkgpod_model::Publish,
        mount: Option<(&str, &str)>,
    ) -> Result<pkgpod_model::Version> {
        self.apply(repo, crate::publish::Operation::Image(op, image, mount))
    }

    fn can_stage_file(&self, name: &str) -> Result<bool> {
        self.read(|db| Ok(crate::paths::scope(db, &self.actor, name)?.1.stage()))
    }
    fn can_publish_files(&self, name: &str, op: &pkgpod_model::Publish) -> Result<bool> {
        self.read(|db| Ok(crate::paths::scope(db, &self.actor, name)?.1.publish(op)))
    }
    fn path_rules(
        &self,
        name: &str,
        input: Option<pkgpod_model::PathRules>,
    ) -> Result<pkgpod_model::PathRules> {
        match input {
            None => self.read(|db| crate::paths::visible_rules(db, &self.actor, name)),
            Some(input) => self.write(|db| crate::paths::replace(db, &self.actor, name, input)),
        }
    }

    fn services(&self) -> Result<Vec<pkgpod_model::ServiceAccount>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            services::list_services(db)
        })
    }
    fn set_service(
        &self,
        name: &str,
        input: &pkgpod_model::ServiceInput,
    ) -> Result<pkgpod_model::ServiceAccount> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            services::set(db, &access::token_owner(db, &self.actor)?, name, input)
        })
    }
    fn disable_service(&self, name: &str, revision: u64) -> Result<pkgpod_model::ServiceAccount> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            services::disable(db, &access::token_owner(db, &self.actor)?, name, revision)
        })
    }
    fn service_tokens(&self, name: &str) -> Result<Vec<TokenInfo>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            services::get(db, name)?;
            credentials::tokens(db, name)
        })
    }
    fn issue_service(
        &self,
        name: &str,
        input: &pkgpod_model::ServiceIssue,
        digest: &str,
    ) -> Result<i64> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            services::issue(db, name, input, digest)
        })
    }
    fn revoke_service(&self, name: &str, id: &str) -> Result<()> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            services::get(db, name)?;
            credentials::revoke(db, name, id)
        })
    }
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
                "SELECT password_hash FROM users WHERE name = ?1 AND enabled AND name NOT IN (SELECT name FROM service_accounts)",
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

    fn request_context(&self) -> Result<pkgpod_model::RequestContext> {
        self.read(|db| access::request_context(db, &self.actor))
    }

    fn people(&self) -> Result<pkgpod_model::People> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            accounts::people(db)
        })
    }

    fn users(&self) -> Result<Vec<User>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            list(
                db,
                "SELECT name, admin, enabled FROM users WHERE name NOT IN (SELECT name FROM service_accounts) ORDER BY name",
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
            let actor = access::identify(db, &self.actor)?;
            let user = accounts::set_enabled(db, name, enabled)?;
            if !enabled {
                services::suspend_unowned(db, &actor)?;
            }
            Ok(user)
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
            let team = accounts::set_members(db, name, members)?;
            services::suspend_unowned(db, &access::identify(db, &self.actor)?)?;
            Ok(team)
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
            if required {
                access::require_admin(db, &self.actor)?;
            }
            let (head, rights) = Head::authorized(db, &self.actor, repo)?;
            let id = head.id;
            crate::groups::require_regular(db, id)?;
            if !rights.unprotect || crate::sources::is_source(db, id)? {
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
            credentials::revoke(db, &owner, id)
        })
    }
}
