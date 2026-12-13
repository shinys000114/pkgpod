// SPDX-License-Identifier: AGPL-3.0-only

//! Linked accounts (`identities`): a user's account at a sign-in
//! integration's provider, by the provider's subject, which never
//! changes. A sign-in through an integration finds its user by the
//! account linked, never by e-mail; with `auto_signup`, one no account
//! is linked to makes a user of the provider's user name (with no
//! password). And the teams an integration's group rules put its users
//! in, set again at each of their sign-ins through it.

use pkgpod_base::now;
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

use super::store::{self, Integration, audit};
use super::{ExternalUser, map_groups};
use pkgpod_base::db::Db;

use crate::auth::{Auth, User};
use crate::{App, Error, Result};

/// A linked account.
#[derive(Debug, Clone)]
pub struct Identity {
    pub id: i64,
    pub user: i64,
    /// Its integration's name and kind.
    pub integration: String,
    pub kind: String,
    /// The provider's id of the account, and its user name there as last
    /// seen.
    pub subject: String,
    pub username: Option<String>,
    pub created: i64,
    pub used: Option<i64>,
}

impl Identity {
    /// As the API answers it.
    pub fn view(&self) -> Value {
        json!({
            "id": self.id,
            "integration": self.integration,
            "kind": self.kind,
            "subject": self.subject,
            "username": self.username,
            "created": self.created,
            "used": self.used,
        })
    }
}

const COLS: &str = "i.id, i.user, d.name, d.kind, i.subject, i.username, i.created, i.used";

fn row(r: &rusqlite::Row) -> rusqlite::Result<Identity> {
    Ok(Identity {
        id: r.get(0)?,
        user: r.get(1)?,
        integration: r.get(2)?,
        kind: r.get(3)?,
        subject: r.get(4)?,
        username: r.get(5)?,
        created: r.get(6)?,
        used: r.get(7)?,
    })
}

/// The linked accounts of user `user` (its id), by integration.
pub fn of_user(app: &App, user: i64) -> Result<Vec<Identity>> {
    Ok(app.db.read(|c| {
        c.prepare(&format!(
            "SELECT {COLS} FROM identities i JOIN idps d ON d.id = i.idp
             WHERE i.user = ?1 ORDER BY d.name"
        ))?
        .query_map([user], row)?
        .collect()
    })?)
}

/// The user the account `subject` at integration `i` is linked to.
pub fn user_of(db: &Db, auth: &Auth, i: &Integration, subject: &str) -> Result<Option<User>> {
    let name: Option<String> = db.read(|c| {
        c.query_row(
            "SELECT u.name FROM identities i JOIN users u ON u.id = i.user
             WHERE i.idp = ?1 AND i.subject = ?2",
            params![i.id, subject],
            |r| r.get(0),
        )
        .optional()
    })?;
    name.map(|n| auth.user(&n)).transpose()
}

/// Notes a sign-in through account `ext` at `i`: when, and its user
/// name there now.
pub fn used(db: &Db, i: &Integration, ext: &ExternalUser) -> Result<()> {
    db.write(|tx| {
        tx.execute(
            "UPDATE identities SET used = ?1, username = ?2 WHERE idp = ?3 AND subject = ?4",
            params![now(), ext.username, i.id, ext.subject],
        )
    })?;
    Ok(())
}

/// Whether `user` may link account `ext` at `i`: refused when it is
/// linked already (to them or another user), or they have another
/// account there. Asked before a link costs anything else (lane a,
/// P10e: one of the user's steps), and again by [`link`].
pub fn may_link(app: &App, user: &User, i: &Integration, ext: &ExternalUser) -> Result<()> {
    let had: Option<(i64, String)> = app.db.read(|c| {
        c.query_row(
            "SELECT i.user, i.subject FROM identities i
             WHERE i.idp = ?1 AND (i.subject = ?2 OR i.user = ?3)
             ORDER BY i.subject = ?2 DESC LIMIT 1",
            params![i.id, ext.subject, user.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
    })?;
    match had {
        Some((u, s)) if u == user.id && s == ext.subject => Err(Error::Conflict(format!(
            "This {} account is already linked to your account.",
            i.name
        ))),
        Some((u, s)) if s == ext.subject && u != user.id => Err(Error::Conflict(format!(
            "This {} account is linked to another user. Sign in with it, or ask a server admin \
             to unlink it.",
            i.name
        ))),
        Some(_) => Err(Error::Conflict(format!(
            "Your account is linked to another {} account. Unlink it under My account first.",
            i.name
        ))),
        None => Ok(()),
    }
}

/// Links account `ext` at `i` to `user` (by `actor`): refused when it is
/// another user's, or `user` has another account there.
pub fn link(
    app: &App,
    actor: &str,
    user: &User,
    i: &Integration,
    ext: &ExternalUser,
) -> Result<()> {
    link_as(app, actor, user, i, ext, false)
}

/// [`link`], and with `drop_password` (lane a, P10e: a directory's entry
/// linked becomes its user's way in) the user's password here taken
/// away in the same write: their sessions end and an authenticator app
/// being set up goes, as at a password change; their tokens stay.
/// Audited (password).
pub fn link_as(
    app: &App,
    actor: &str,
    user: &User,
    i: &Integration,
    ext: &ExternalUser,
    drop_password: bool,
) -> Result<()> {
    may_link(app, user, i, ext)?;
    let t = now();
    app.db
        .write(|tx| {
            tx.execute(
                "INSERT INTO identities (user, idp, subject, username, created, used)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                params![user.id, i.id, ext.subject, ext.username, t],
            )?;
            if drop_password {
                tx.execute("UPDATE users SET password = NULL WHERE id = ?1", [user.id])?;
                tx.execute("DELETE FROM sessions WHERE user = ?1", [user.id])?;
                tx.execute(
                    "DELETE FROM user_totp WHERE user = ?1 AND confirmed IS NULL",
                    [user.id],
                )?;
            }
            Ok(())
        })
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(f, _)
                if f.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Error::Conflict(format!(
                    "This {} account was linked meanwhile; reload My account.",
                    i.name
                ))
            }
            e => e.into(),
        })?;
    let detail = format!("{} {}", i.name, ext.username);
    audit(&app.db, actor, "identity link", "user", &user.name, &detail);
    if drop_password {
        let detail = format!("dropped: signs in through {}", i.name);
        app.auth.audit(actor, "password", &user.name, &detail);
    }
    Ok(())
}

/// Unlinks account `id` of `user` (by `actor`). `own`: the user's own
/// asking, refused when it would leave them no way to sign in (no
/// password, no other linked account).
pub fn unlink(app: &App, actor: &str, user: &User, id: i64, own: bool) -> Result<()> {
    let mine = of_user(app, user.id)?;
    let Some(it) = mine.iter().find(|x| x.id == id) else {
        return Err(Error::NotFound(format!(
            "{} has no linked account {id}",
            user.name
        )));
    };
    if own {
        let password: Option<String> = app.db.read(|c| {
            c.query_row("SELECT password FROM users WHERE id = ?1", [user.id], |r| {
                r.get(0)
            })
        })?;
        if password.is_none() && mine.len() < 2 {
            // A directory's user (LDAP) sets no password here.
            return Err(Error::Conflict(if it.kind == "ldap" {
                format!(
                    "Your {} account is how you sign in: link another account first.",
                    it.integration
                )
            } else {
                format!(
                    "Your {} account is your only way to sign in. Set a password under My \
                     account, or link another account, first.",
                    it.integration
                )
            }));
        }
    }
    app.db
        .write(|tx| tx.execute("DELETE FROM identities WHERE id = ?1", [id]))?;
    let detail = format!(
        "{} {}",
        it.integration,
        it.username.as_deref().unwrap_or("")
    );
    audit(
        &app.db,
        actor,
        "identity unlink",
        "user",
        &user.name,
        detail.trim_end(),
    );
    Ok(())
}

/// Why account `ext` at `i` makes no user (`auto_signup` on, no
/// account linked): its user name is not one here, or is taken. Words
/// that say what to do.
pub fn cannot_sign_up(auth: &Auth, i: &Integration, ext: &ExternalUser) -> Option<String> {
    let name = ext.username.as_str();
    if crate::auth::check_user_name(name).is_err() {
        return Some(format!(
            "No account is linked to this {} account, and its user name {name:?} cannot be a \
             user name here. Ask a server admin to make you an account; then sign in and link \
             it under My account.",
            i.name
        ));
    }
    if auth.user(name).is_ok() {
        return Some(format!(
            "No account is linked to this {} account, and the user name {name} is taken here. \
             If it is yours, sign in another way and link it under My account; otherwise ask a \
             server admin.",
            i.name
        ));
    }
    None
}

/// Makes a user of account `ext` at `i` (`auto_signup`), named as the
/// provider names it, with no password and no role, the account linked;
/// refused as [`cannot_sign_up`] says.
pub fn sign_up(db: &Db, auth: &Auth, i: &Integration, ext: &ExternalUser) -> Result<User> {
    if let Some(why) = cannot_sign_up(auth, i, ext) {
        return Err(Error::Conflict(why));
    }
    let name = ext.username.as_str();
    let t = now();
    db.write(|tx| {
        let id: i64 = tx.query_row(
            "INSERT INTO users (name, password, admin, created) VALUES (?1, NULL, 0, ?2)
             RETURNING id",
            params![name, t],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO identities (user, idp, subject, username, created, used)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            params![id, i.id, ext.subject, name, t],
        )
    })
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(f, _)
            if f.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            Error::Conflict(format!(
                "The user name {name} was taken meanwhile; ask a server admin."
            ))
        }
        e => e.into(),
    })?;
    let actor = format!("signin:{}", i.name);
    let detail = format!("sign-in {} {name}", i.name);
    audit(db, &actor, "user create", "user", name, &detail);
    auth.user(name)
}

/// Sets the teams `user` is in by integration `i`'s group rules, of the
/// groups a sign-in through it read: adds them to the teams a rule
/// gives, with the higher role of the rules that match; sets the role
/// of a membership `i` made; takes them out of the teams `i` put them
/// in that no rule gives any more (every one, lane y (P10d), when `i`
/// has no rule left). Memberships added by hand (or by another
/// integration) are never changed. Nothing when the provider gave no
/// list (`groups` none), nor without rules when `user` holds no place
/// of `i`'s (no write then). Each change is audited (kind team, by
/// `signin:<name>`).
pub fn sync_groups(db: &Db, i: &Integration, user: &User, groups: Option<&[String]>) -> Result<()> {
    let Some(groups) = groups else {
        return Ok(());
    };
    let rules = store::rules_of(db, i.id)?;
    if rules.is_empty() {
        let holds: bool = db.read(|c| {
            c.query_row(
                "SELECT EXISTS (SELECT 1 FROM team_members WHERE user = ?1 AND source = ?2)",
                params![user.id, i.id],
                |r| r.get(0),
            )
        })?;
        if !holds {
            return Ok(());
        }
    }
    let flat: Vec<(String, i64, String)> = rules
        .iter()
        .map(|(r, team)| (r.pattern.clone(), *team, r.role.clone()))
        .collect();
    let want = map_groups(&flat, groups);
    let u = &user.name;
    let changes = db.write(|tx| {
        let had: Vec<(i64, String, String, Option<i64>)> = tx
            .prepare(
                "SELECT m.team, t.name, m.role, m.source FROM team_members m
                 JOIN teams t ON t.id = m.team WHERE m.user = ?1",
            )?
            .query_map([user.id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mut done: Vec<(String, String)> = Vec::new();
        for (team, role) in &want {
            match had.iter().find(|h| h.0 == *team) {
                None => {
                    tx.execute(
                        "INSERT INTO team_members (team, user, role, source) VALUES (?1, ?2, ?3, ?4)",
                        params![team, user.id, role, i.id],
                    )?;
                    let name: String =
                        tx.query_row("SELECT name FROM teams WHERE id = ?1", [team], |r| {
                            r.get(0)
                        })?;
                    let d = if role == "admin" {
                        format!("+{u} admin")
                    } else {
                        format!("+{u}")
                    };
                    done.push((name, d));
                }
                Some((_, name, had_role, Some(src))) if *src == i.id && had_role != role => {
                    tx.execute(
                        "UPDATE team_members SET role = ?1 WHERE team = ?2 AND user = ?3",
                        params![role, team, user.id],
                    )?;
                    done.push((name.clone(), format!("{u} {role}")));
                }
                Some(_) => {}
            }
        }
        for (team, name, _, src) in &had {
            if *src == Some(i.id) && !want.iter().any(|w| w.0 == *team) {
                tx.execute(
                    "DELETE FROM team_members WHERE team = ?1 AND user = ?2",
                    params![team, user.id],
                )?;
                done.push((name.clone(), format!("-{u}")));
            }
        }
        Ok::<_, Error>(done)
    })?;
    let actor = format!("signin:{}", i.name);
    for (team, d) in changes {
        audit(db, &actor, "team member", "team", &team, &d);
    }
    Ok(())
}
