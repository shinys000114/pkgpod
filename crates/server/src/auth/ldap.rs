// SPDX-License-Identifier: AGPL-3.0-only

//! Passwords an LDAP directory checks (lane b, P10b), for
//! [`Auth::check_password`]: a user with no password of their own and
//! an account linked at an enabled LDAP sign-in integration signs in
//! with the directory's password; a name no user has is tried at each
//! enabled LDAP integration with `auto_signup`, and a user made of it
//! only when the directory takes the password.
//!
//! Only a sign-in binds ([`Auth::sign_in`]: the console's login,
//! `POST /api/v1/login`, a password change), and lane a (P10e) a
//! signed-in person's linking of their entry ([`entry`]) at any enabled
//! LDAP integration, counted as a sign-in with that name is (their
//! password here then dropped): a password sent with Basic to the API
//! or a serving listener never reaches the directory.
//! Lane s (P10c): Basic of an LDAP user is refused as Basic of a name
//! no user has is, a wrong password after a check of the same length,
//! counted toward a lock the same: what it answers never tells the
//! one from the other (a token is what such a user sends there).
//!
//! Lane y (P10d): a directory takes a name whatever its case and the
//! spaces around it, so a name no user has is counted and locked as
//! its [`canonical`] form, the user of that name's count and lock when
//! there is one; once the directory says whose entry it is, that
//! user's lock holds too. A refusal takes as long as a password's
//! check, whoever it is of.
//!
//! [`Auth::check_password`] runs on the blocking pool (every caller
//! spawns it there), so the directory is asked by blocking on the
//! runtime's handle.

use std::cell::Cell;

use pkgpod_base::db::Db;
use rusqlite::{OptionalExtension, params};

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
    // Review 1 #5: as long as a name no user has takes.
    Some(refused(password, "", true))
}

/// A wrong password, answered after a check as long as a password's
/// (`who` and `user` as [`Checked::Wrong`] says them), so that time
/// tells a directory's user from no one.
fn refused(password: &str, who: &'static str, user: bool) -> Checked {
    #[cfg(test)]
    tests::REFUSED.with(|n| n.set(n.get() + 1));
    super::verify_password(password, super::dummy_hash());
    Checked::Wrong { who, user }
}

/// The name logins of `name`, which no user has, are counted by: as a
/// directory matches it, without the spaces around it, in lower case.
pub(super) fn canonical(name: &str) -> String {
    name.trim().to_lowercase()
}

/// The lock on `key`'s logins at `now`, as [`Auth::check_password`]
/// reads a user's: a count's in memory that no row says, or a row of
/// `login_locks`. A count whose row is gone (lifted) goes with it.
fn locked(auth: &Auth, key: &lockout::Key, now: i64) -> Option<i64> {
    let held = auth.counts.held(key, now);
    if let Some((until, false)) = held {
        return Some(until);
    }
    let row: Option<i64> = auth
        .db
        .read(|c| {
            c.query_row(
                "SELECT until FROM login_locks WHERE user = ?1 AND addr = ?2 AND until > ?3",
                params![key.0, key.1, now],
                |r| r.get(0),
            )
            .optional()
        })
        .ok()
        .flatten();
    if row.is_none() && held.is_some() {
        auth.counts.clear(key);
    }
    row
}

/// What a sign-in through `i` of `user` notes: when, the name there,
/// the teams its group rules give.
fn signed_in(db: &Db, i: &Integration, user: &User, ext: &ExternalUser) -> crate::Result<()> {
    accounts::used(db, i, ext)?;
    accounts::sync_groups(db, i, user, ext.groups.as_deref())
}

/// The check of `name`, which no user has, from the client of `key`.
/// Lane y (P10d): counted and locked as its [`canonical`] form, which
/// `key` becomes: a user's of that name (`Alice` and `alice ` are
/// `alice`'s guesses), or a name no user has. Refused (a wrong
/// password, after a check of a password's length) unless an enabled
/// LDAP integration with `auto_signup` takes the password, never under
/// Basic nor for a name no user may have; then the user its account is
/// linked to (when that user's logins are not locked), or a new one of
/// its name.
pub(super) fn unknown(
    auth: &Auth,
    name: &str,
    password: &str,
    key: &mut lockout::Key,
    now: i64,
) -> Checked {
    let canon = canonical(name);
    let of_user = canon != name && auth.user(&canon).is_ok();
    *key = lockout::key(&canon, &key.1);
    if let Some(until) = locked(auth, key, now) {
        return Checked::Locked(until);
    }
    let wrong = || refused(password, "unknown users", of_user);
    if !allowed() || super::check_user_name(name).is_err() {
        return wrong();
    }
    for i in integrations(&auth.db).iter().filter(|i| i.auto_signup) {
        let Some(ext) = bind(&auth.db, i, name, password) else {
            continue;
        };
        let user = match accounts::user_of(&auth.db, auth, i, &ext.subject) {
            Ok(Some(u)) if u.disabled => return wrong(),
            Ok(Some(u)) => u,
            Ok(None) => match accounts::sign_up(&auth.db, auth, i, &ext) {
                Ok(u) => u,
                Err(e) => {
                    tracing::info!("LDAP sign-in {}: no user made for {name}: {e}", i.name);
                    return wrong();
                }
            },
            Err(e) => {
                tracing::warn!("LDAP sign-in {}: {e}", i.name);
                return wrong();
            }
        };
        // The user the directory says it is: its own lock holds.
        let own = lockout::key(&user.name, &key.1);
        if own != *key
            && let Some(until) = locked(auth, &own, now)
        {
            return Checked::Locked(until);
        }
        if let Err(e) = signed_in(&auth.db, i, &user, &ext) {
            tracing::warn!("LDAP sign-in {}: {e}", i.name);
        }
        let two_step = two_step(&auth.db, user.id);
        let policy = policy(&auth.db);
        let c = after(auth, user, key, now, two_step, policy.as_deref());
        if !matches!(c, Checked::Locked(_)) {
            // A right password clears its user's count too.
            auth.counts.clear(&own);
        }
        return c;
    }
    wrong()
}

/// Lane a (P10e): the entry of `typed` at LDAP integration `i`, when
/// the directory takes `password` for it: what a signed-in person links
/// to their account ([`accounts::link`]), whatever `auto_signup` says.
/// Counted and locked as the login form's try of `typed` from the
/// client of `addr` is (by the user of that name, else by its
/// [`canonical`] form), so that linking guesses no more passwords than
/// logging in does; a name no user may have is not sent to the
/// directory.
pub(crate) fn entry(
    auth: &Auth,
    i: &Integration,
    typed: &str,
    password: &str,
    addr: &str,
) -> crate::Result<ExternalUser> {
    let now = pkgpod_base::now();
    let name = match auth.user(typed) {
        Ok(_) => typed.to_string(),
        Err(_) => canonical(typed),
    };
    let key = lockout::key(&name, addr);
    if let Some(until) = locked(auth, &key, now) {
        return Err(crate::Error::LoginLocked(super::left(until, now)));
    }
    let found = match super::check_user_name(typed) {
        Ok(()) => bind(&auth.db, i, typed, password),
        Err(_) => None,
    };
    let Some(ext) = found else {
        let user = auth.user(&key.0).is_ok();
        let who = if user { "" } else { "unknown users" };
        auth.login_failed(typed, who, "console");
        return Err(match auth.counts.failed(&key, now, user) {
            (n, None) => crate::Error::LoginFailed(lockout::delay(n)),
            (n, Some((until, started))) => {
                if started {
                    auth.lock(&key, user, n, until, "console", now);
                }
                crate::Error::LoginLocked(super::left(until, now))
            }
        });
    };
    if let Some((until, _)) = auth.counts.held(&key, now) {
        return Err(crate::Error::LoginLocked(super::left(until, now)));
    }
    auth.counts.clear(&key);
    Ok(ext)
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::super::lockout::Refused;
    use super::*;
    use crate::sso::ldap::testutil::{Mode, fake};

    thread_local! {
        /// The refusals this thread answered after a password's check.
        pub(super) static REFUSED: Cell<u32> = const { Cell::new(0) };
    }

    /// An Auth with an enabled LDAP integration `dir` of the fake
    /// directory at `url`, which lets new people in.
    fn auth(url: &str) -> (tempfile::TempDir, Arc<Auth>) {
        let d = tempfile::tempdir().unwrap();
        let db = Arc::new(Db::open(&d.path().join("t.db")).unwrap());
        crate::schema::migrate(&db).unwrap();
        pkgpod_engine::schema::migrate(&db).unwrap();
        let config = serde_json::json!({"ldap": {
            "url": url, "plain": true, "timeout": 5,
            "user_dn": "uid={user},ou=people,dc=example,dc=org",
        }})
        .to_string();
        db.write(|tx| {
            tx.execute(
                "INSERT INTO idps (name, kind, config, auto_signup, enabled, created)
                 VALUES ('dir', 'ldap', ?1, 1, 1, 0)",
                [config],
            )
        })
        .unwrap();
        (d, Arc::new(Auth::new(db)))
    }

    /// `f` run as a sign-in runs: on the blocking pool, binds allowed.
    fn signing(f: impl FnOnce() + Send + 'static) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async { tokio::task::spawn_blocking(move || binding(f)).await })
            .unwrap();
    }

    /// Wrong passwords under the case and space variants of a
    /// directory user's name are that user's: they lock its logins from
    /// that client, as a row, and nobody's elsewhere. A name no user may
    /// have never reaches the directory. A user whose name is not the
    /// lower case one (Bob) is locked under any name the directory takes
    /// for its entry (bob).
    #[test]
    fn ldap_name_variants_count_as_the_user_they_reach() {
        let (url, seen) = fake(Mode::Answer);
        let (_d, a) = auth(&url);
        let binds = move || seen.lock().unwrap().binds.len();
        let t = pkgpod_base::now();
        let b = a.clone();
        signing(move || {
            let a = &b;
            let si = |n: &str, pw: &str, addr: &str| a.sign_in_at(n, pw, "console", addr, t).err();
            assert_eq!(si("alice", "hello123", ""), None, "made");
            let variants = ["Alice", "ALICE", "alice ", " alice", "aLiCe"];
            for i in 0..11 {
                let _ = si(variants[i % variants.len()], "wrong-password", "");
            }
            assert!(matches!(
                si("alice", "hello123", ""),
                Some(Refused::Locked(_))
            ));
            assert!(matches!(
                si("ALICE", "hello123", ""),
                Some(Refused::Locked(_))
            ));
            let rows: Vec<String> =
                a.db.read(|c| {
                    c.prepare("SELECT user FROM login_locks")?
                        .query_map([], |r| r.get(0))?
                        .collect()
                })
                .unwrap();
            assert_eq!(rows, ["alice"]);
            assert_eq!(si("alice", "hello123", "192.0.2.1"), None);
            let n = binds();
            assert!(matches!(
                si(" alice", "hello123", "192.0.2.2"),
                Some(Refused::Wrong(_))
            ));
            assert_eq!(binds(), n, "no bind for a name no user may have");

            // Bob, linked to bob's entry, locked by wrong passwords.
            a.create_user("Bob", "bob-password-1", false).unwrap();
            a.db.write(|tx| {
                tx.execute("UPDATE users SET password = NULL WHERE name = 'Bob'", [])?;
                tx.execute(
                    "INSERT INTO identities (user, idp, subject, username, created)
                     SELECT id, 1, 'uid=bob,ou=people,dc=example,dc=org', 'bob', 0
                     FROM users WHERE name = 'Bob'",
                    [],
                )
            })
            .unwrap();
            for _ in 0..11 {
                let _ = si("Bob", "wrong-password", "192.0.2.3");
            }
            assert!(matches!(
                si("bob", "bob12345", "192.0.2.3"),
                Some(Refused::Locked(_))
            ));
            assert_eq!(si("bob", "bob12345", "192.0.2.4"), None);
        });
    }

    /// Review 1 #5: a directory user's wrong password is refused after
    /// a password's check, as a name no user has is, so time tells
    /// neither from the other; a right one takes none.
    #[test]
    fn ldap_refusals_take_a_password_check() {
        let (url, _) = fake(Mode::Answer);
        let (_d, a) = auth(&url);
        let t = pkgpod_base::now();
        let b = a.clone();
        signing(move || {
            let a = &b;
            let checks = |n: &str, pw: &str| {
                REFUSED.with(|r| r.set(0));
                let _ = a.sign_in_at(n, pw, "console", "192.0.2.5", t);
                REFUSED.with(|r| r.get())
            };
            assert_eq!(checks("alice", "hello123"), 0, "made");
            assert_eq!(checks("alice", "wrong-password"), 1, "a directory user's");
            assert_eq!(checks("nobody", "wrong-password"), 1, "no user's");
            assert_eq!(checks("alice", "hello123"), 0);
        });
    }
}
