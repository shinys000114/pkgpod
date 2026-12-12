// SPDX-License-Identifier: AGPL-3.0-only

//! Turning two-step sign-in on and off ([`super::steps`] checks it at
//! sign-in): a user's authenticator app (its seed kept unconfirmed until
//! a first code matches it), recovery codes (made with the first second
//! step turned on, gone with the last), what a user has of it, and a
//! server admin's reset of it all. The server's `two_factor` keeps the
//! last second step of a user it covers from being turned off by the
//! user.

use pkgpod_base::now;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use super::{Auth, User, keys, steps};
use crate::{Error, Result};

/// A security key as its user sees it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct KeyInfo {
    pub id: i64,
    pub name: String,
    pub created: i64,
    /// When it last signed in; none yet.
    pub used: Option<i64>,
}

/// What a user has of two-step sign-in.
#[derive(Debug, Clone, Serialize)]
pub struct TwoStep {
    /// An authenticator app is on (confirmed by a code).
    pub app: bool,
    pub keys: Vec<KeyInfo>,
    /// Recovery codes not used yet.
    pub recovery_codes: i64,
    /// The server's `two_factor` asks it of the user.
    pub required: bool,
}

/// What a server admin's reset turned off ([`Auth::reset_two_step`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Reset {
    pub app: bool,
    pub keys: usize,
    pub recovery_codes: usize,
}

impl Reset {
    /// In words, for the audit row and the answer.
    pub fn said(&self) -> String {
        let mut v = Vec::new();
        if self.app {
            v.push("the authenticator app".to_string());
        }
        match self.keys {
            0 => {}
            1 => v.push("1 security key".into()),
            n => v.push(format!("{n} security keys")),
        }
        match self.recovery_codes {
            0 => {}
            1 => v.push("1 recovery code".into()),
            n => v.push(format!("{n} recovery codes")),
        }
        if v.is_empty() {
            "nothing was on".into()
        } else {
            v.join(", ")
        }
    }
}

/// How long an authenticator app being set up waits for its first
/// code, in seconds: then it is set up again.
pub const SETUP_SECS: i64 = 10 * 60;

/// What a first code is told when no authenticator app is being set up
/// by its session (or it waited too long).
pub(crate) const NOT_BEING_SET_UP: &str = "no authenticator app is being set up in this browser, \
     or it was begun more than 10 minutes ago: start again";

impl Auth {
    /// Whether the server's `two_factor` asks a second step of `user`.
    pub fn policy_covers(&self, user: &User) -> Result<bool> {
        let p = keys::get_setting(&self.db, crate::ops::settings::TWO_FACTOR.name)?;
        Ok(steps::policy_covers(p.as_deref(), user.admin))
    }

    /// What `user` has of two-step sign-in.
    pub fn two_step(&self, user: &User) -> Result<TwoStep> {
        let (app, codes, keys) = self.db.read(|c| {
            let app: bool = c.query_row(
                "SELECT EXISTS (SELECT 1 FROM user_totp WHERE user = ?1 AND confirmed IS NOT NULL)",
                [user.id],
                |r| r.get(0),
            )?;
            let codes: i64 = c.query_row(
                "SELECT count(*) FROM recovery_codes WHERE user = ?1 AND used IS NULL",
                [user.id],
                |r| r.get(0),
            )?;
            let mut st = c.prepare(
                "SELECT id, name, created, used FROM webauthn_keys WHERE user = ?1 ORDER BY id",
            )?;
            let keys = st
                .query_map([user.id], |r| {
                    Ok(KeyInfo {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        created: r.get(2)?,
                        used: r.get(3)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, rusqlite::Error>((app, codes, keys))
        })?;
        Ok(TwoStep {
            app,
            keys,
            recovery_codes: codes,
            required: self.policy_covers(user)?,
        })
    }

    /// Keeps `sealed` as the authenticator seed of user `user` (its id),
    /// not confirmed, set up from console session `sid` (its cookie
    /// value), in place of one not confirmed yet; refused while an
    /// authenticator app is on.
    pub fn begin_totp(&self, user: i64, sid: &str, sealed: &[u8]) -> Result<()> {
        let kept = self.db.write(|tx| {
            tx.execute(
                "INSERT INTO user_totp (user, seed, created, session) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (user) DO UPDATE SET seed = excluded.seed,
                     created = excluded.created, last_step = NULL,
                     session = excluded.session
                 WHERE user_totp.confirmed IS NULL",
                params![user, sealed, now(), super::sha(sid)],
            )
        })?;
        if kept == 0 {
            return Err(Error::Conflict(
                "an authenticator app is on already: turn it off first to set up another".into(),
            ));
        }
        Ok(())
    }

    /// The sealed seed of the authenticator app of user `user` (its id)
    /// not confirmed yet, if session `sid` set it up in the last
    /// [`SETUP_SECS`]: none that another session began, nor one older.
    pub fn unconfirmed_totp(&self, user: i64, sid: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.db.read(|c| {
            c.query_row(
                "SELECT seed FROM user_totp
                 WHERE user = ?1 AND confirmed IS NULL AND session = ?2 AND created > ?3",
                params![user, super::sha(sid), now() - SETUP_SECS],
                |r| r.get(0),
            )
            .optional()
        })?)
    }

    /// Turns on the authenticator app of user `user` (its id) that
    /// session `sid` set up, `sealed` its seed (as its first code was
    /// checked against), that code matched at `step` (taken: the code
    /// works no more). Whether it is the user's first second step (no
    /// security key either): its recovery codes are then to be made.
    pub fn confirm_totp(&self, user: i64, sid: &str, sealed: &[u8], step: i64) -> Result<bool> {
        let first = self.db.write(|tx| {
            let n = tx.execute(
                "UPDATE user_totp SET confirmed = ?1, last_step = ?2, session = NULL
                 WHERE user = ?3 AND confirmed IS NULL AND session = ?4 AND seed = ?5
                     AND created > ?6",
                params![
                    now(),
                    step,
                    user,
                    super::sha(sid),
                    sealed,
                    now() - SETUP_SECS
                ],
            )?;
            if n == 0 {
                return Ok(None);
            }
            let keys: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM webauthn_keys WHERE user = ?1)",
                [user],
                |r| r.get(0),
            )?;
            Ok::<_, rusqlite::Error>(Some(!keys))
        })?;
        first.ok_or_else(|| Error::Conflict(NOT_BEING_SET_UP.into()))
    }

    /// Refuses to take away the last second step of `user` while the
    /// server's `two_factor` asks one of it: `what` goes, `others` stay.
    pub(crate) fn keep_a_step(&self, user: &User, others: bool, what: &str) -> Result<()> {
        if !others && self.policy_covers(user)? {
            return Err(Error::Forbidden(format!(
                "this server asks you for two-step sign-in: set up another way (an \
                 authenticator app or a security key) before you remove {what}"
            )));
        }
        Ok(())
    }

    /// Turns off the authenticator app of `user` (set up or on). With
    /// the last second step, the recovery codes go too.
    pub fn totp_off(&self, user: &User) -> Result<()> {
        let keys: bool = self.db.read(|c| {
            c.query_row(
                "SELECT EXISTS (SELECT 1 FROM webauthn_keys WHERE user = ?1)",
                [user.id],
                |r| r.get(0),
            )
        })?;
        self.keep_a_step(user, keys, "the authenticator app")?;
        let gone = self.db.write(|tx| {
            let n = tx.execute("DELETE FROM user_totp WHERE user = ?1", [user.id])?;
            if !keys {
                tx.execute("DELETE FROM recovery_codes WHERE user = ?1", [user.id])?;
            }
            Ok::<_, rusqlite::Error>(n)
        })?;
        if gone == 0 {
            return Err(Error::NotFound("no authenticator app is on".into()));
        }
        Ok(())
    }

    /// Turns off every second step of user `user` (its id): its
    /// authenticator app, security keys and recovery codes (a server
    /// admin's reset, whatever `two_factor` says). What it had.
    pub fn reset_two_step(&self, user: i64) -> Result<Reset> {
        Ok(self.db.write(|tx| {
            let app = tx.execute(
                "DELETE FROM user_totp WHERE user = ?1 AND confirmed IS NOT NULL",
                [user],
            )? > 0;
            tx.execute("DELETE FROM user_totp WHERE user = ?1", [user])?;
            let keys = tx.execute("DELETE FROM webauthn_keys WHERE user = ?1", [user])?;
            let recovery_codes = tx.execute(
                "DELETE FROM recovery_codes WHERE user = ?1 AND used IS NULL",
                [user],
            )?;
            tx.execute("DELETE FROM recovery_codes WHERE user = ?1", [user])?;
            Ok::<_, rusqlite::Error>(Reset {
                app,
                keys,
                recovery_codes,
            })
        })?)
    }
}

/// The longest name of a security key.
const KEY_NAME_MAX: usize = 64;

/// A security key's name as given: trimmed, not empty, not too long.
pub fn key_name(name: &str) -> Result<String> {
    let n = name.trim();
    if n.is_empty() {
        return Err(Error::field("name", "give the security key a name"));
    }
    if n.chars().count() > KEY_NAME_MAX || n.chars().any(char::is_control) {
        return Err(Error::field(
            "name",
            format!("a security key's name is one line of at most {KEY_NAME_MAX} characters"),
        ));
    }
    Ok(n.to_string())
}

/// A security key of a user as stored, to check an assertion with.
pub struct StoredKey {
    pub id: i64,
    pub public_key: Vec<u8>,
    pub alg: i64,
    pub sign_count: u32,
}

impl Auth {
    /// Keeps `challenge` on session `sid` (its cookie value): the one a
    /// security key answers next there.
    pub fn set_challenge(&self, sid: &str, challenge: &str) -> Result<()> {
        self.db.write(|tx| {
            tx.execute(
                "UPDATE sessions SET challenge = ?1 WHERE hash = ?2",
                params![challenge, super::sha(sid)],
            )
        })?;
        Ok(())
    }

    /// The challenge kept on session `sid`, taken: checked once, whether
    /// the answer matches or not.
    pub fn take_challenge(&self, sid: &str) -> Result<Option<String>> {
        let h = super::sha(sid);
        Ok(self.db.write(|tx| {
            let ch: Option<String> = tx
                .query_row(
                    "SELECT challenge FROM sessions WHERE hash = ?1",
                    [&h],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            tx.execute("UPDATE sessions SET challenge = NULL WHERE hash = ?1", [&h])?;
            Ok::<_, rusqlite::Error>(ch)
        })?)
    }

    /// The credential IDs of the security keys of user `user` (its id).
    pub fn key_credentials(&self, user: i64) -> Result<Vec<Vec<u8>>> {
        Ok(self.db.read(|c| {
            let mut st =
                c.prepare("SELECT credential FROM webauthn_keys WHERE user = ?1 ORDER BY id")?;
            st.query_map([user], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }

    /// Keeps a security key just registered for user `user` (its id),
    /// named `name`; refused when the key is registered already (by
    /// anyone). The key, and whether it is the user's first second step
    /// (its recovery codes are then to be made).
    pub fn add_key(
        &self,
        user: i64,
        name: &str,
        key: &crate::mfa::webauthn::NewKey,
    ) -> Result<(KeyInfo, bool)> {
        let t = now();
        let r = self.db.write(|tx| {
            let there: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM webauthn_keys WHERE credential = ?1)",
                [&key.credential],
                |r| r.get(0),
            )?;
            if there {
                return Ok(None);
            }
            let first: bool = tx.query_row(
                "SELECT NOT EXISTS (SELECT 1 FROM user_totp WHERE user = ?1 AND confirmed IS NOT NULL)
                     AND NOT EXISTS (SELECT 1 FROM webauthn_keys WHERE user = ?1)",
                [user],
                |r| r.get(0),
            )?;
            tx.execute(
                "INSERT INTO webauthn_keys (user, name, credential, public_key, alg, sign_count, created)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    user,
                    name,
                    key.credential,
                    key.public_key,
                    key.alg,
                    key.sign_count,
                    t
                ],
            )?;
            Ok::<_, rusqlite::Error>(Some((tx.last_insert_rowid(), first)))
        })?;
        let Some((id, first)) = r else {
            return Err(Error::Conflict(
                "this security key is registered already".into(),
            ));
        };
        let info = KeyInfo {
            id,
            name: name.to_string(),
            created: t,
            used: None,
        };
        Ok((info, first))
    }

    /// The security key of user `user` (its id) with credential ID
    /// `credential`, if it is the user's.
    pub fn key_of(&self, user: i64, credential: &[u8]) -> Result<Option<StoredKey>> {
        Ok(self.db.read(|c| {
            c.query_row(
                "SELECT id, public_key, alg, sign_count FROM webauthn_keys
                 WHERE user = ?1 AND credential = ?2",
                params![user, credential],
                |r| {
                    Ok(StoredKey {
                        id: r.get(0)?,
                        public_key: r.get(1)?,
                        alg: r.get(2)?,
                        sign_count: r.get(3)?,
                    })
                },
            )
            .optional()
        })?)
    }

    /// Notes that key `id` signed in, its counter now `count`.
    pub fn key_used(&self, id: i64, count: u32) -> Result<()> {
        self.db.write(|tx| {
            tx.execute(
                "UPDATE webauthn_keys SET sign_count = ?1, used = ?2 WHERE id = ?3",
                params![count, now(), id],
            )
        })?;
        Ok(())
    }

    /// Names key `id` of user `user` (its id) `name`.
    pub fn rename_key(&self, user: i64, id: i64, name: &str) -> Result<KeyInfo> {
        let k = self.db.write(|tx| {
            tx.query_row(
                "UPDATE webauthn_keys SET name = ?1 WHERE id = ?2 AND user = ?3
                 RETURNING id, name, created, used",
                params![name, id, user],
                |r| {
                    Ok(KeyInfo {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        created: r.get(2)?,
                        used: r.get(3)?,
                    })
                },
            )
            .optional()
        })?;
        k.ok_or_else(|| Error::NotFound(format!("you have no security key {id}")))
    }

    /// Key `id` of `user`, as [`Auth::delete_key`] would remove it: its
    /// name, and whether another second step stays; refused as that
    /// is (not there, or the last while the server's `two_factor` asks
    /// one of the user).
    pub fn key_to_delete(&self, user: &User, id: i64) -> Result<(String, bool)> {
        let (name, others): (Option<String>, bool) = self.db.read(|c| {
            let name = c
                .query_row(
                    "SELECT name FROM webauthn_keys WHERE id = ?1 AND user = ?2",
                    params![id, user.id],
                    |r| r.get(0),
                )
                .optional()?;
            let others: bool = c.query_row(
                "SELECT EXISTS (SELECT 1 FROM user_totp WHERE user = ?1 AND confirmed IS NOT NULL)
                     OR EXISTS (SELECT 1 FROM webauthn_keys WHERE user = ?1 AND id != ?2)",
                params![user.id, id],
                |r| r.get(0),
            )?;
            Ok::<_, rusqlite::Error>((name, others))
        })?;
        let name = name.ok_or_else(|| Error::NotFound(format!("you have no security key {id}")))?;
        self.keep_a_step(user, others, "your last security key")?;
        Ok((name, others))
    }

    /// Removes key `id` of `user`: its name. With the last second step,
    /// the recovery codes go too; refused for the last while the
    /// server's `two_factor` asks one of the user.
    pub fn delete_key(&self, user: &User, id: i64) -> Result<String> {
        let (name, others) = self.key_to_delete(user, id)?;
        self.db.write(|tx| {
            tx.execute(
                "DELETE FROM webauthn_keys WHERE id = ?1 AND user = ?2",
                params![id, user.id],
            )?;
            if !others {
                tx.execute("DELETE FROM recovery_codes WHERE user = ?1", [user.id])?;
            }
            Ok::<_, rusqlite::Error>(())
        })?;
        Ok(name)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pkgpod_base::db::Db;

    use super::*;

    fn auth() -> (tempfile::TempDir, Auth) {
        let d = tempfile::tempdir().unwrap();
        let db = Arc::new(Db::open(&d.path().join("t.db")).unwrap());
        crate::schema::migrate(&db).unwrap();
        pkgpod_engine::schema::migrate(&db).unwrap();
        (d, Auth::new(db))
    }

    /// An authenticator app is set up (again, while not confirmed),
    /// then confirmed once; the first second step asks for recovery
    /// codes, a later one does not. One on is not set up again; turned
    /// off it goes, with the codes when it was the last.
    #[test]
    fn two_step_an_app_is_set_up_confirmed_and_turned_off() {
        let (_d, a) = auth();
        let u = a.create_user("dev", "password2", false).unwrap();
        assert!(!a.two_step(&u).unwrap().app);
        a.begin_totp(u.id, "s1", b"seed-1").unwrap();
        a.begin_totp(u.id, "s1", b"seed-2").unwrap();
        assert_eq!(a.unconfirmed_totp(u.id, "s1").unwrap().unwrap(), b"seed-2");
        assert!(!a.two_step_on(u.id).unwrap());
        assert!(
            a.confirm_totp(u.id, "s1", b"seed-2", 7).unwrap(),
            "the first"
        );
        assert!(matches!(
            a.confirm_totp(u.id, "s1", b"seed-2", 8),
            Err(Error::Conflict(_))
        ));
        assert!(a.two_step_on(u.id).unwrap());
        assert!(a.unconfirmed_totp(u.id, "s1").unwrap().is_none());
        assert!(matches!(
            a.begin_totp(u.id, "s1", b"seed-3"),
            Err(Error::Conflict(_))
        ));
        a.make_recovery_codes(u.id).unwrap();
        let t = a.two_step(&u).unwrap();
        assert_eq!((t.app, t.recovery_codes, t.required), (true, 10, false));
        a.totp_off(&u).unwrap();
        let t = a.two_step(&u).unwrap();
        assert_eq!((t.app, t.recovery_codes), (false, 0));
        assert!(matches!(a.totp_off(&u), Err(Error::NotFound(_))));
        // With a security key on, the app is not the first.
        a.db.write(|tx| {
            tx.execute(
                "INSERT INTO webauthn_keys (user, name, credential, public_key, alg, created)
                 VALUES (?1, 'key', X'01', X'02', -7, 1)",
                [u.id],
            )
        })
        .unwrap();
        a.begin_totp(u.id, "s1", b"seed-4").unwrap();
        assert!(!a.confirm_totp(u.id, "s1", b"seed-4", 9).unwrap());
        a.make_recovery_codes(u.id).unwrap();
        a.totp_off(&u).unwrap();
        assert_eq!(a.two_step(&u).unwrap().recovery_codes, 10, "a key stays");
    }

    /// P10d: an authenticator app being set up is its session's alone:
    /// another session neither sees nor confirms it (and begins its
    /// own, in its place), one confirmed seed is the one checked, and
    /// it waits 10 minutes, or until the password changes.
    #[test]
    fn two_step_an_app_being_set_up_is_its_session_s_for_ten_minutes() {
        let (_d, a) = auth();
        let u = a.create_user("dev", "password2", false).unwrap();
        a.begin_totp(u.id, "mallory", b"planted").unwrap();
        assert!(a.unconfirmed_totp(u.id, "alice").unwrap().is_none());
        assert!(matches!(
            a.confirm_totp(u.id, "alice", b"planted", 1),
            Err(Error::Conflict(_))
        ));
        a.begin_totp(u.id, "alice", b"hers").unwrap();
        assert!(a.unconfirmed_totp(u.id, "mallory").unwrap().is_none());
        assert_eq!(a.unconfirmed_totp(u.id, "alice").unwrap().unwrap(), b"hers");
        // A seed begun since the code was checked is not turned on.
        assert!(matches!(
            a.confirm_totp(u.id, "alice", b"planted", 1),
            Err(Error::Conflict(_))
        ));
        // Ten minutes on, it is set up again.
        let aged = |a: &Auth, secs: i64| {
            a.db.write(|tx| {
                tx.execute(
                    "UPDATE user_totp SET created = ?1 WHERE user = ?2",
                    params![now() - secs, u.id],
                )
            })
            .unwrap();
        };
        aged(&a, SETUP_SECS - 5);
        assert!(a.unconfirmed_totp(u.id, "alice").unwrap().is_some());
        aged(&a, SETUP_SECS);
        assert!(a.unconfirmed_totp(u.id, "alice").unwrap().is_none());
        assert!(matches!(
            a.confirm_totp(u.id, "alice", b"hers", 1),
            Err(Error::Conflict(_))
        ));
        // A new password takes it away; an app on stays.
        a.begin_totp(u.id, "alice", b"hers").unwrap();
        a.set_password("dev", "password3", false).unwrap();
        let rows = |a: &Auth| -> i64 {
            a.db.read(|c| c.query_row("SELECT count(*) FROM user_totp", [], |r| r.get(0)))
                .unwrap()
        };
        assert_eq!(rows(&a), 0);
        a.begin_totp(u.id, "alice", b"hers").unwrap();
        a.confirm_totp(u.id, "alice", b"hers", 1).unwrap();
        a.set_password("dev", "password4", false).unwrap();
        assert!(a.two_step(&u).unwrap().app);
    }

    /// The server's policy keeps the last second step of one it covers;
    /// a server admin's reset turns everything off whatever it says.
    #[test]
    fn two_step_the_policy_keeps_the_last_step_and_a_reset_takes_all() {
        let (_d, a) = auth();
        let u = a.create_user("boss", "password2", true).unwrap();
        a.begin_totp(u.id, "s1", b"seed").unwrap();
        a.confirm_totp(u.id, "s1", b"seed", 1).unwrap();
        a.make_recovery_codes(u.id).unwrap();
        keys::set_setting(&a.db, "two_factor", Some("admins")).unwrap();
        assert!(a.two_step(&u).unwrap().required);
        assert!(matches!(a.totp_off(&u), Err(Error::Forbidden(_))));
        assert!(a.two_step_on(u.id).unwrap());
        let r = a.reset_two_step(u.id).unwrap();
        assert_eq!(
            r,
            Reset {
                app: true,
                keys: 0,
                recovery_codes: 10
            }
        );
        assert_eq!(r.said(), "the authenticator app, 10 recovery codes");
        assert!(!a.two_step_on(u.id).unwrap());
        assert_eq!(a.reset_two_step(u.id).unwrap().said(), "nothing was on");
    }

    /// What is done to two-step sign-in is audited as done to the user,
    /// never to a repository that has the user's name.
    #[test]
    fn two_step_changes_are_audited_as_the_user_s() {
        for action in [
            "two-step on",
            "two-step off",
            "two-step reset",
            "recovery codes",
        ] {
            assert_eq!(super::super::audit_kind(action), "user", "{action}");
        }
    }
}
