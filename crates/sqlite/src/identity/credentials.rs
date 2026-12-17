// SPDX-License-Identifier: AGPL-3.0-only
use super::{Head, access, list, storage};
use pkgpod_model::{Error, Result, TokenInfo, TokenInput};
use rusqlite::{Connection, OptionalExtension, params};

const THIRTY_DAYS: u32 = 30 * 24 * 60 * 60;

fn prune_expired(db: &Connection) -> Result<()> {
    // Bound cleanup work in the issuance transaction.
    db.execute(
        "DELETE FROM sessions WHERE digest IN (
            SELECT digest FROM sessions WHERE expires_at <= unixepoch()
            ORDER BY expires_at LIMIT 128
        )",
        [],
    )
    .map_err(storage)?;
    Ok(())
}

// The expensive password check ran outside the write transaction. Ensure
// its result still applies before signing in or changing an account's keys.
pub(super) fn confirm_password(db: &Connection, name: &str, verified_hash: &str) -> Result<()> {
    db.query_row(
        "SELECT 1 FROM users WHERE name = ?1 AND password_hash = ?2 AND enabled AND name NOT IN (SELECT name FROM service_accounts)",
        params![name, verified_hash],
        |_| Ok(()),
    )
    .optional()
    .map_err(storage)?
    .ok_or(Error::Unauthenticated)
}

pub(super) fn login(
    db: &Connection,
    name: &str,
    verified_hash: &str,
    digest: &str,
    ttl: u32,
) -> Result<i64> {
    confirm_password(db, name, verified_hash)?;
    start_session(db, name, digest, ttl)
}

// Called within the same write transaction as the password or passkey check.
pub(super) fn start_session(db: &Connection, name: &str, digest: &str, ttl: u32) -> Result<i64> {
    if digest.is_empty() || !(1..=THIRTY_DAYS).contains(&ttl) {
        return Err(Error::Invalid("invalid session parameters".into()));
    }
    prune_expired(db)?;
    db.query_row(
        "INSERT INTO sessions (digest, owner, expires_at)
         SELECT ?1, name, unixepoch() + ?2 FROM users
          WHERE name = ?3 AND enabled AND name NOT IN (SELECT name FROM service_accounts)
         RETURNING expires_at",
        params![digest, ttl, name],
        |r| r.get(0),
    )
    .optional()
    .map_err(storage)?
    .ok_or(Error::Unauthenticated)
}

pub(super) fn issue(db: &Connection, owner: &str, input: &TokenInput, digest: &str) -> Result<i64> {
    if digest.is_empty() || !(60..=THIRTY_DAYS).contains(&input.ttl_seconds) {
        return Err(Error::Invalid(
            "token lifetime must be 60..2592000 seconds".into(),
        ));
    }
    let repo = Head::lookup(db, &input.repo)?.id;
    let scope = access::token_scope(&input.role)?;
    let mut rights = access::for_user(db, owner, repo)?;
    if !rights.maintain {
        let mut stmt = db
            .prepare("SELECT role FROM file_roles WHERE member=?1 AND repo=?2")
            .map_err(storage)?;
        let roles = stmt
            .query_map(params![owner, repo], |r| r.get::<_, String>(0))
            .map_err(storage)?;
        for role in roles {
            let partial = access::token_scope(&role.map_err(storage)?)?;
            rights.read = true;
            rights.publish |= partial.publish;
            rights.maintain |= partial.maintain;
        }
    }
    if !rights.read
        || (scope.publish && !rights.publish)
        || (scope.maintain && !rights.maintain)
        || (scope.release && !rights.release)
    {
        return Err(Error::Forbidden);
    }
    prune_expired(db)?;
    db.query_row(
        "INSERT INTO sessions (digest, owner, expires_at, token_id, repo, role)
         VALUES (?1, ?2, unixepoch() + ?3, lower(hex(randomblob(16))), ?4, ?5)
         RETURNING expires_at",
        params![digest, owner, input.ttl_seconds, repo, input.role],
        |r| r.get(0),
    )
    .map_err(storage)
}

pub(super) fn tokens(db: &Connection, owner: &str) -> Result<Vec<TokenInfo>> {
    list(
        db,
        "SELECT s.token_id, r.name, s.role, s.expires_at FROM sessions AS s
         JOIN repositories AS r ON s.repo = r.id
         WHERE NOT EXISTS(SELECT 1 FROM delegations d WHERE d.digest=s.digest) AND s.owner = ?1 AND s.expires_at > unixepoch()
         ORDER BY s.expires_at, s.token_id",
        [owner],
        |row| {
            Ok(TokenInfo {
                id: row.get(0)?,
                repo: row.get(1)?,
                role: row.get(2)?,
                expires_at: row.get(3)?,
            })
        },
    )
}

pub(super) fn revoke(db: &Connection, owner: &str, id: &str) -> Result<()> {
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
}
