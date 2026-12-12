// SPDX-License-Identifier: AGPL-3.0-only

//! Passwords an LDAP directory checks (lane b, P10b), for
//! [`Auth::check_password`]: a user with no password of their own and
//! an account linked at an enabled LDAP sign-in integration signs in
//! with the directory's password; a name no user has is tried at each
//! enabled LDAP integration with `auto_signup`, and a user made of it
//! only when the directory takes the password.
//!
//! Only a sign-in binds ([`Auth::sign_in`]: the console's login,
//! `POST /api/v1/login`, a password change): a password sent with
//! Basic to the API or a serving listener never reaches the directory.
//! Lane s (P10c): Basic of an LDAP user is refused as Basic of a name
//! no user has is, a wrong password after a check of the same length,
//! counted toward a lock the same: what it answers never tells the
//! one from the other (a token is what such a user sends there).
//!
//! [`Auth::check_password`] runs on the blocking pool (every caller
//! spawns it there), so the directory is asked by blocking on the
//! runtime's handle.

use std::cell::Cell;

use pkgpod_base::db::Db;
use rusqlite::params;

use super::seal::{Bound, KEY_FILE, Seal};
use super::{Auth, Caller, Checked, User, lockout, steps};
use crate::sso::store::{self, Integration};
use crate::sso::{ExternalUser, Kind, accounts};

thread_local! {
    /// Whether this thread's password check may bind to a directory.
    static BINDING: Cell<bool> = const { Cell::new(false) };
}

/// Runs `f` with binds to LDAP directories allowed on this thread: a
/// sign-in's password check, not Basic's.
pub(crate) fn binding<T>(f: impl FnOnce() -> T) -> T {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            BINDING.set(self.0);
        }
    }
    let _reset = Reset(BINDING.replace(true));
    f()
}

fn allowed() -> bool {
    BINDING.get()
}

/// The enabled LDAP integrations.
fn integrations(db: &Db) -> Vec<Integration> {
    match store::all(db) {
        Ok(all) => all
            .into_iter()
            .filter(|i| i.enabled && i.kind == Kind::Ldap)
            .collect(),
        Err(e) => {
            tracing::warn!("LDAP sign-in integrations: {e}");
            Vec::new()
        }
    }
}

/// `password` checked at `i`'s directory for `user`: who the directory
/// says it is, or why not (logged where it is not a wrong password).
fn bind(db: &Db, i: &Integration, user: &str, password: &str) -> Option<ExternalUser> {
    if password.is_empty() {
        return None;
    }
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        tracing::warn!(
            "LDAP sign-in {}: no runtime to ask the directory on",
            i.name
        );
        return None;
    };
    let service = match &i.secret {
        None => None,
        Some(sealed) => {
            let key = Seal::load(&db.path().with_file_name(KEY_FILE));
            match key.and_then(|k| {
                let k = k.ok_or_else(|| crate::Error::Invalid("no secrets key".into()))?;
                let plain = k.open_bound(Bound::Idp(i.id), sealed)?;
                Ok(String::from_utf8_lossy(&plain).into_owned())
            }) {
                Ok(p) => Some(p),
                Err(e) => {
                    tracing::warn!("LDAP sign-in {}: its service password: {e}", i.name);
                    return None;
                }
            }
        }
    };
    match rt.block_on(crate::sso::ldap::login(
        &i.config,
        service.as_deref(),
        user,
        password,
    )) {
        Ok(ext) => Some(ext),
        Err(e) if e == crate::sso::ldap::REFUSED => None,
        Err(e) => {
            tracing::warn!("LDAP sign-in {}: {e}", i.name);
            None
        }
    }
}

/// The step after a right password of `user`'s ([`Auth::check_password`]
/// decides it alike): a lock started meanwhile, the second step, its
/// turning on, or none.
fn after(
    auth: &Auth,
    user: User,
    key: &lockout::Key,
    now: i64,
    two_step: bool,
    policy: Option<&str>,
) -> Checked {
    if let Some((until, _)) = auth.counts.held(key, now) {
        return Checked::Locked(until);
    }
    auth.counts.clear(key);
    let enroll = !two_step && steps::policy_covers(policy, user.admin);
    let c = Caller {
        user: Some(user),
        scope: None,
    };
    if two_step {
        Checked::Second(c)
    } else if enroll {
        Checked::Enroll(c)
    } else {
        Checked::Ok(c)
    }
}

/// The check of `user`, who has no password of their own: none (a
/// wrong password, as of a name no user has) under Basic, which never
/// asks a directory, or when no enabled LDAP integration has an account
/// of theirs; else the directory's answer.
pub(super) fn user(
    auth: &Auth,
    user: &User,
    password: &str,
    key: &lockout::Key,
    now: i64,
    two_step: bool,
    policy: Option<&str>,
) -> Option<Checked> {
    if !allowed() {
        return None;
    }
    let linked: Vec<(i64, String, Option<String>)> = auth
        .db
        .read(|c| {
            c.prepare(
                "SELECT i.idp, i.subject, i.username FROM identities i JOIN idps d ON d.id = i.idp
                 WHERE i.user = ?1 AND d.kind = 'ldap' AND d.enabled ORDER BY d.name",
            )?
            .query_map([user.id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect()
        })
        .ok()?;
    if linked.is_empty() {
        return None;
    }
    let all = integrations(&auth.db);
    for (idp, subject, username) in linked {
        let Some(i) = all.iter().find(|i| i.id == idp) else {
            continue;
        };
        let name = username.as_deref().unwrap_or(&user.name);
        let Some(ext) = bind(&auth.db, i, name, password) else {
            continue;
        };
        if ext.subject != subject {
            tracing::warn!(
                "LDAP sign-in {}: {name} is another entry than {}'s",
                i.name,
                user.name
            );
            continue;
        }
        if let Err(e) = signed_in(&auth.db, i, user, &ext) {
            tracing::warn!("LDAP sign-in {}: {e}", i.name);
        }
        return Some(after(auth, user.clone(), key, now, two_step, policy));
    }
    Some(Checked::Wrong {
        who: "",
        user: true,
    })
}

/// What a sign-in through `i` of `user` notes: when, the name there,
/// the teams its group rules give.
fn signed_in(db: &Db, i: &Integration, user: &User, ext: &ExternalUser) -> crate::Result<()> {
    accounts::used(db, i, ext)?;
    accounts::sync_groups(db, i, user, ext.groups.as_deref())
}

/// The check of `name`, which no user has: none unless an enabled LDAP
/// integration with `auto_signup` takes the password (then the user
/// its account is linked to, or a new one of its name), and never under
/// Basic.
pub(super) fn unknown(
    auth: &Auth,
    name: &str,
    password: &str,
    key: &lockout::Key,
    now: i64,
) -> Option<Checked> {
    if !allowed() {
        return None;
    }
    for i in integrations(&auth.db).iter().filter(|i| i.auto_signup) {
        let Some(ext) = bind(&auth.db, i, name, password) else {
            continue;
        };
        let user = match accounts::user_of(&auth.db, auth, i, &ext.subject) {
            Ok(Some(u)) if u.disabled => return Some(wrong()),
            Ok(Some(u)) => u,
            Ok(None) => match accounts::sign_up(&auth.db, auth, i, &ext) {
                Ok(u) => u,
                Err(e) => {
                    tracing::info!("LDAP sign-in {}: no user made for {name}: {e}", i.name);
                    return Some(wrong());
                }
            },
            Err(e) => {
                tracing::warn!("LDAP sign-in {}: {e}", i.name);
                return Some(wrong());
            }
        };
        if let Err(e) = signed_in(&auth.db, i, &user, &ext) {
            tracing::warn!("LDAP sign-in {}: {e}", i.name);
        }
        let two_step = two_step(&auth.db, user.id);
        let policy = policy(&auth.db);
        return Some(after(auth, user, key, now, two_step, policy.as_deref()));
    }
    None
}

/// A name no user has, refused (counted as one unknown is).
fn wrong() -> Checked {
    Checked::Wrong {
        who: "unknown users",
        user: false,
    }
}

/// The server's `two_factor`, as [`Auth::check_password`] reads it.
fn policy(db: &Db) -> Option<String> {
    db.read(|c| {
        c.query_row(
            "SELECT value FROM settings WHERE name = ?1",
            [crate::ops::settings::TWO_FACTOR.name],
            |r| r.get(0),
        )
    })
    .ok()
}

/// Whether user `id` signs in in two steps.
fn two_step(db: &Db, id: i64) -> bool {
    db.read(|c| {
        c.query_row(
            "SELECT EXISTS (SELECT 1 FROM user_totp t WHERE t.user = ?1 AND t.confirmed IS NOT NULL)
                 OR EXISTS (SELECT 1 FROM webauthn_keys k WHERE k.user = ?1)",
            params![id],
            |r| r.get(0),
        )
    })
    .unwrap_or(false)
}

/// How `user`'s password sign-in is recorded on their session: `ldap`
/// for a user the directory checks (no password of their own, an
/// account linked at an LDAP integration), else `password`.
pub fn method(auth: &Auth, user: &User) -> &'static str {
    let ldap: bool = auth
        .db
        .read(|c| {
            c.query_row(
                "SELECT u.password IS NULL AND EXISTS (
                     SELECT 1 FROM identities i JOIN idps d ON d.id = i.idp
                     WHERE i.user = u.id AND d.kind = 'ldap')
                 FROM users u WHERE u.id = ?1",
                [user.id],
                |r| r.get(0),
            )
        })
        .unwrap_or(false);
    if ldap { "ldap" } else { "password" }
}
