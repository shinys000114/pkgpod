// SPDX-License-Identifier: AGPL-3.0-only
//! WebAuthn challenge and signature validation live in the server. All
//! credential changes and session creation use the catalog transaction.
use super::{Database, access, credentials, list, storage, unbound};
use pkgpod_model::{Actor, Error, PasskeyInfo, Result};
use rusqlite::{Connection, OptionalExtension, Row, params};

fn info(row: &Row<'_>) -> rusqlite::Result<PasskeyInfo> {
    Ok(PasskeyInfo {
        id: row.get(0)?,
        label: row.get(1)?,
        created_at: row.get(2)?,
    })
}

fn confirm_owner(db: &Connection, actor: &Actor, owner: &str, verified_hash: &str) -> Result<()> {
    if access::token_owner(db, actor)? != owner {
        return Err(Error::Forbidden);
    }
    credentials::confirm_password(db, owner, verified_hash)
}

impl Database {
    pub fn passkeys(&self) -> Result<Vec<PasskeyInfo>> {
        self.read(|db| {
            let owner = access::token_owner(db, &self.actor)?;
            list(
                db,
                "SELECT id, label, created_at FROM passkeys
                 WHERE owner = ?1 ORDER BY created_at, id",
                [owner],
                info,
            )
        })
    }

    pub fn passkey_credentials(&self, owner: &str) -> Result<Vec<(String, String)>> {
        unbound(&self.actor)?;
        self.read(|db| {
            list(
                db,
                "SELECT p.id, p.credential FROM passkeys p JOIN users u ON p.owner = u.name
                 WHERE p.owner = ?1 AND u.enabled ORDER BY p.created_at, p.id",
                [owner],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
    }

    pub fn add_passkey(
        &self,
        owner: &str,
        verified_hash: &str,
        id: &str,
        label: &str,
        data: &str,
    ) -> Result<PasskeyInfo> {
        self.write(|db| {
            confirm_owner(db, &self.actor, owner, verified_hash)?;
            if id.len() != 64
                || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                || data.is_empty()
            {
                return Err(Error::Invalid("invalid passkey credential".into()));
            }
            if label.len() > 80 || label.trim().is_empty() || label.chars().any(char::is_control) {
                return Err(Error::Invalid(
                    "passkey label must be 1..80 printable bytes".into(),
                ));
            }
            let count: i64 = db
                .query_row(
                    "SELECT COUNT(*) FROM passkeys WHERE owner = ?1",
                    [owner],
                    |r| r.get(0),
                )
                .map_err(storage)?;
            if count >= 16 {
                return Err(Error::Policy(
                    "Each user can register up to 16 passkeys. Remove an existing passkey first."
                        .into(),
                ));
            }
            db.query_row(
                "INSERT INTO passkeys(id, owner, label, credential) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO NOTHING RETURNING id, label, created_at",
                params![id, owner, label, data],
                info,
            )
            .optional()
            .map_err(storage)?
            .ok_or_else(|| Error::Policy("Passkey already registered.".into()))
        })
    }

    pub fn remove_passkey(&self, owner: &str, verified_hash: &str, id: &str) -> Result<()> {
        self.write(|db| {
            confirm_owner(db, &self.actor, owner, verified_hash)?;
            let removed = db
                .execute(
                    "DELETE FROM passkeys WHERE owner = ?1 AND id = ?2",
                    params![owner, id],
                )
                .map_err(storage)?;
            if removed == 0 {
                return Err(Error::NotFound);
            }
            Ok(())
        })
    }

    pub fn passkey_login(
        &self,
        owner: &str,
        id: &str,
        previous: &str,
        updated: &str,
        session_digest: &str,
        ttl: u32,
    ) -> Result<i64> {
        unbound(&self.actor)?;
        self.write(|db| {
            // Compare the full signed-in credential snapshot. For authenticators
            // without a signature counter, a fresh challenge may leave it unchanged.
            let matched = db
                .execute(
                    "UPDATE passkeys SET credential = ?4
                     WHERE owner = ?1 AND id = ?2 AND credential = ?3 AND ?4 <> ''",
                    params![owner, id, previous, updated],
                )
                .map_err(storage)?;
            if matched == 0 {
                return Err(Error::Unauthenticated);
            }
            // Also checks that the owner is enabled. A failed session insert
            // rolls back the credential update, including its counter.
            credentials::start_session(db, owner, session_digest, ttl)
        })
    }
}

#[cfg(test)]
mod tests;
