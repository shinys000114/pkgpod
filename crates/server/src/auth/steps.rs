// SPDX-License-Identifier: AGPL-3.0-only

//! Signing in in two steps: after a right password, an authenticator
//! app's code (TOTP, its seed sealed in `user_totp`) or a recovery code
//! (`recovery_codes`, each by its sha256, taken once). A user has a
//! second step on with a confirmed authenticator app or a security key;
//! the server setting `two_factor` asks one of those who have none
//! (server admins, or everyone) before their password signs them in.
//! The policy is of passwords alone: tokens and outside sign-ins pass
//! by it.
//!
//! Wrong codes are counted as wrong passwords are ([`super::lockout`]),
//! apart from them, under the user's name with [`lockout::CODE_SUFFIX`]:
//! by client address, and (lane x, P10d) from every address, so that
//! more than ten lock the user's codes wherever they come from. A
//! password known does not open the way to guessing codes, whatever
//! addresses the guesser has.

use pkgpod_base::now;
use rusqlite::{OptionalExtension, params};
use sha2::{Digest as _, Sha256};

use super::{Auth, Refused, User, left, lockout};
use crate::App;
use crate::auth::seal::Bound;

/// Checks an authenticator app's code (`code`, as typed) against its
/// seed at time `now` (seconds), past the step last taken: the step it
/// matched, which is taken then; none when it does not.
pub type TotpCheck = fn(seed: &[u8], code: &str, now: i64, last_step: Option<i64>) -> Option<i64>;

/// A code as typed, as an authenticator app's check takes it: without
/// the spaces and dashes people put in to read it (`123 456`).
pub fn typed_code(code: &str) -> String {
    code.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect()
}

/// How long a session waits for its second step (or for one to be
/// turned on), in seconds.
pub const STEP_SECS: i64 = 5 * 60;

/// How many recovery codes a user is given at once.
pub const RECOVERY_CODES: usize = 10;

/// Whether the server's `two_factor` (`policy`, its stored value) asks
/// a second step of a user (`admin`: a server admin) who has none.
pub fn policy_covers(policy: Option<&str>, admin: bool) -> bool {
    match policy {
        Some("everyone") => true,
        Some("admins") => admin,
        _ => false,
    }
}

/// What a recovery code is kept as: the sha256 (hex) of its letters and
/// digits, lower case, whatever separates them as typed.
pub fn recovery_hash(code: &str) -> String {
    let norm: String = code
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    pkgpod_base::digest::hex(&Sha256::digest(norm.as_bytes()))
}

/// A new recovery code: ten letters and digits (none read as another:
/// no 0, 1, l or o), in two groups of five.
fn recovery_code() -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let pick: [u8; 10] = rand::random();
    let mut s = String::with_capacity(11);
    for (i, b) in pick.iter().enumerate() {
        if i == 5 {
            s.push('-');
        }
        s.push(ALPHABET[usize::from(b & 31)] as char);
    }
    s
}

impl Auth {
    /// Gives user `user` (its id) [`RECOVERY_CODES`] new recovery codes,
    /// in place of those it had: the codes, shown once (only their
    /// hashes are kept).
    pub fn make_recovery_codes(&self, user: i64) -> crate::Result<Vec<String>> {
        let codes: Vec<String> = (0..RECOVERY_CODES).map(|_| recovery_code()).collect();
        self.db.write(|tx| {
            tx.execute("DELETE FROM recovery_codes WHERE user = ?1", [user])?;
            for c in &codes {
                tx.execute(
                    "INSERT INTO recovery_codes (user, hash) VALUES (?1, ?2)",
                    params![user, recovery_hash(c)],
                )?;
            }
            Ok::<_, rusqlite::Error>(())
        })?;
        Ok(codes)
    }

    /// Whether user `user` (its id) has a password (one who signs in
    /// only elsewhere has none).
    pub fn has_password(&self, user: i64) -> crate::Result<bool> {
        Ok(self.db.read(|c| {
            c.query_row(
                "SELECT password IS NOT NULL FROM users WHERE id = ?1",
                [user],
                |r| r.get(0),
            )
        })?)
    }

    /// Whether user `user` (its id) signs in in two steps: a confirmed
    /// authenticator app, or a security key.
    pub fn two_step_on(&self, user: i64) -> crate::Result<bool> {
        Ok(self.db.read(|c| {
            c.query_row(
                "SELECT EXISTS (SELECT 1 FROM user_totp WHERE user = ?1 AND confirmed IS NOT NULL)
                     OR EXISTS (SELECT 1 FROM webauthn_keys WHERE user = ?1)",
                [user],
                |r| r.get(0),
            )
        })?)
    }

    /// Checks `code`, the second step of `user` (whose password was
    /// right) given at `surface` from client address `addr`, at `now`:
    /// an authenticator app's code (its seed opened by `open`), taken
    /// once, or an unused recovery code, used then. How it signed in
    /// (`totp` or `recovery`); a wrong one is logged and counted toward
    /// a lock of its own, from `addr` and from every address
    /// ([`lockout::code_keys`]): the answer waits as the larger count
    /// says, and either lock refuses.
    pub(crate) fn second_step_at(
        &self,
        user: &User,
        code: &str,
        surface: &'static str,
        addr: &str,
        now: i64,
        open: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
    ) -> Result<&'static str, Refused> {
        let keys = lockout::code_keys(&user.name, addr);
        let counts = self.counts.codes();
        let mut held = false;
        for key in &keys {
            match counts.held(key, now) {
                // A lock no row says is the memory's alone.
                Some((until, false)) => return Err(Refused::Locked(left(until, now))),
                Some(_) => held = true,
                None => {}
            }
        }
        let row: Option<i64> = self
            .db
            .read(|c| {
                c.query_row(
                    "SELECT max(until) FROM login_locks
                     WHERE user = ?1 AND addr IN (?2, '') AND until > ?3",
                    params![keys[0].0, addr, now],
                    |r| r.get(0),
                )
            })
            .ok()
            .flatten();
        if let Some(until) = row {
            return Err(Refused::Locked(left(until, now)));
        }
        if held {
            // Its row is gone: the lock was lifted (pkgpod admin unlock).
            keys.iter().for_each(|k| counts.clear(k));
        }
        if let Some(how) = self.code_matches(user, code, now, open) {
            keys.iter().for_each(|k| counts.clear(k));
            return Ok(how);
        }
        self.login_failed(&user.name, "", surface);
        let (mut most, mut until) = (0, None);
        let mut started = Vec::new();
        for key in &keys {
            let (n, lock) = counts.failed(key, now, true);
            most = most.max(n);
            if let Some((u, new)) = lock {
                until = until.max(Some(u));
                if new {
                    started.push((key, n, u));
                }
            }
        }
        // The lock of every address (the first key) covers the one of
        // this address that started with it: one row, one audit line.
        if let Some(&(key, n, u)) = started.first() {
            self.lock(key, true, n, u, surface, now);
            started.iter().skip(1).for_each(|(k, ..)| counts.clear(k));
        }
        match until {
            Some(u) => Err(Refused::Locked(left(u, now))),
            None => Err(Refused::Wrong(lockout::delay(most))),
        }
    }

    /// How `code` signs `user` in, if it does ([`Auth::second_step_at`]).
    fn code_matches(
        &self,
        user: &User,
        code: &str,
        now: i64,
        open: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
    ) -> Option<&'static str> {
        let code = code.trim();
        if code.is_empty() {
            return None;
        }
        let app: Option<(Vec<u8>, Option<i64>)> = self
            .db
            .read(|c| {
                c.query_row(
                    "SELECT seed, last_step FROM user_totp WHERE user = ?1 AND confirmed IS NOT NULL",
                    [user.id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
            })
            .ok()
            .flatten();
        if let Some((sealed, last)) = app
            && let Some(seed) = open(&sealed)
            && let Some(step) = (self.totp_check)(&seed, &typed_code(code), now, last)
        {
            // Taken once: by the first of two requests with it.
            let taken = self
                .db
                .write(|tx| {
                    tx.execute(
                        "UPDATE user_totp SET last_step = ?1
                         WHERE user = ?2 AND (last_step IS NULL OR last_step < ?1)",
                        params![step, user.id],
                    )
                })
                .unwrap_or(0);
            return (taken == 1).then_some("totp");
        }
        let used = self
            .db
            .write(|tx| {
                tx.execute(
                    "UPDATE recovery_codes SET used = ?1 WHERE user = ?2 AND hash = ?3 AND used IS NULL",
                    params![now, user.id, recovery_hash(code)],
                )
            })
            .unwrap_or(0);
        (used == 1).then_some("recovery")
    }
}

impl App {
    /// [`Auth::second_step_at`] now, the seed opened with the server's
    /// key.
    pub fn second_step(
        &self,
        user: &User,
        code: &str,
        surface: &'static str,
        addr: &str,
    ) -> Result<&'static str, Refused> {
        let open = |sealed: &[u8]| self.open_for(Bound::Seed(user.id), sealed).ok();
        self.auth
            .second_step_at(user, code, surface, addr, now(), &open)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use pkgpod_base::db::Db;

    use super::*;
    use crate::auth::{Caller, NewSession, Role, SessionState, Step, TokenKind};

    fn auth() -> (tempfile::TempDir, Auth) {
        let d = tempfile::tempdir().unwrap();
        let db = Arc::new(Db::open(&d.path().join("t.db")).unwrap());
        crate::schema::migrate(&db).unwrap();
        pkgpod_engine::schema::migrate(&db).unwrap();
        (d, Auth::new(db))
    }

    fn run(a: &Auth, q: &str) {
        a.db.write(|tx| tx.execute_batch(q)).unwrap();
    }

    /// The seed of the authenticator app the tests give, as it opens.
    const SEED: &[u8] = b"hello-seed";
    /// The code [`double`] takes.
    const CODE: &str = "123456";

    /// An authenticator's check for the tests: [`CODE`] with [`SEED`],
    /// at the 30-second step of the time, once.
    fn double(seed: &[u8], code: &str, now: i64, last: Option<i64>) -> Option<i64> {
        let step = now / 30;
        (seed == SEED && code == CODE && last.is_none_or(|l| l < step)).then_some(step)
    }

    /// The seed as it is kept, here: as it is.
    fn open(sealed: &[u8]) -> Option<Vec<u8>> {
        Some(sealed.to_vec())
    }

    fn totp(a: &Auth, user: &str, confirmed: &str) {
        a.db.write(|tx| {
            tx.execute(
                &format!(
                    "INSERT INTO user_totp (user, seed, confirmed, created)
                     SELECT id, ?1, {confirmed}, 1 FROM users WHERE name = ?2"
                ),
                params![SEED, user],
            )
        })
        .unwrap();
    }

    fn key(a: &Auth, user: &str) {
        run(
            a,
            &format!(
                "INSERT INTO webauthn_keys (user, name, credential, public_key, alg, created)
                 SELECT id, 'key', X'01' || randomblob(8), X'02', -7, 1 FROM users WHERE name = '{user}'"
            ),
        );
    }

    /// A right password of a user who signs in in two steps is refused
    /// where only one is asked (HTTP Basic), and a second step is asked
    /// where it can be; a wrong one is wrong and counted all the same.
    /// A confirmed authenticator app or a security key turns it on; an
    /// app not confirmed does not.
    #[test]
    fn two_step_users_are_asked_for_a_second_step() {
        let (_d, a) = auth();
        for u in ["dev", "ops", "qa"] {
            a.create_user(u, "password2", false).unwrap();
        }
        totp(&a, "dev", "1");
        key(&a, "ops");
        totp(&a, "qa", "NULL");
        let t = now();
        for u in ["dev", "ops"] {
            assert_eq!(
                a.login_at(u, "password2", "api", "", t).err(),
                Some(Refused::SecondFactor),
                "{u}"
            );
            let (c, step) = a.sign_in_at(u, "password2", "api", "", t).unwrap();
            assert_eq!((c.name(), c.scope.is_none(), step), (u, true, Step::Second));
            assert!(a.two_step_on(c.user.unwrap().id).unwrap());
        }
        assert!(a.login_at("qa", "password2", "api", "", t).is_ok());
        let secs = |s| Some(Refused::Wrong(Duration::from_secs(s)));
        let said: Vec<_> = (0..3)
            .map(|_| a.login_at("dev", "wrong-password", "api", "", t).err())
            .collect();
        assert_eq!(said, [secs(0), secs(0), secs(1)]);
        // A right password clears the count, as it does without.
        assert!(a.sign_in_at("dev", "password2", "api", "", t).is_ok());
        assert_eq!(
            a.login_at("dev", "wrong-password", "api", "", t).err(),
            secs(0)
        );
        // As does a disabled user: refused.
        a.set_flags("ops", None, Some(true)).unwrap();
        assert!(matches!(
            a.sign_in_at("ops", "password2", "api", "", t),
            Err(Refused::Wrong(_))
        ));
        // From the error, the answer's code.
        let e: crate::Error = Refused::SecondFactor.into();
        assert_eq!((e.status().as_u16(), e.code()), (401, "token_required"));
        let e: crate::Error = Refused::Enroll.into();
        assert_eq!(e.code(), "token_required");
    }

    /// The server's `two_factor` asks server admins, or everyone, who
    /// have no second step to turn one on before their password signs
    /// them in; one who has one is asked for it instead.
    #[test]
    fn two_step_the_policy_asks_for_enrolment() {
        let (_d, a) = auth();
        a.create_user("dev", "password2", false).unwrap();
        a.create_user("boss", "password2", true).unwrap();
        let t = now();
        let step = |u: &str| a.sign_in_at(u, "password2", "api", "", t).map(|x| x.1);
        assert_eq!(
            (step("dev"), step("boss")),
            (Ok(Step::Done), Ok(Step::Done))
        );
        let policy = |v: &str| {
            crate::auth::keys::set_setting(&a.db, "two_factor", Some(v)).unwrap();
        };
        policy("admins");
        assert_eq!(
            (step("dev"), step("boss")),
            (Ok(Step::Done), Ok(Step::Enroll))
        );
        assert_eq!(
            a.login_at("boss", "password2", "api", "", t).err(),
            Some(Refused::Enroll)
        );
        policy("everyone");
        assert_eq!(step("dev"), Ok(Step::Enroll));
        key(&a, "dev");
        assert_eq!(step("dev"), Ok(Step::Second));
        policy("off");
        assert_eq!(step("boss"), Ok(Step::Done));
        assert!(policy_covers(Some("everyone"), false));
        assert!(!policy_covers(Some("admins"), false));
        assert!(!policy_covers(None, true));
    }

    /// A password checked once is remembered (apt sends many requests),
    /// but not past a second step turned on: refused at once, and taken
    /// again once it is off.
    #[test]
    fn two_step_turned_on_stops_a_remembered_password() {
        let (_d, a) = auth();
        a.create_user("dev", "password2", false).unwrap();
        let t = now();
        assert!(a.login_at("dev", "password2", "serving", "", t).is_ok());
        assert_eq!(a.verified.lock().unwrap().len(), 1);
        key(&a, "dev");
        assert_eq!(
            a.login_at("dev", "password2", "serving", "", t).err(),
            Some(Refused::SecondFactor)
        );
        run(&a, "DELETE FROM webauthn_keys");
        assert!(a.login_at("dev", "password2", "serving", "", t).is_ok());
        crate::auth::keys::set_setting(&a.db, "two_factor", Some("everyone")).unwrap();
        assert_eq!(
            a.login_at("dev", "password2", "serving", "", t).err(),
            Some(Refused::Enroll)
        );
    }

    /// A second step: an authenticator app's code once (not again in its
    /// step), a recovery code once (as typed, any case, any separator);
    /// a wrong one is counted toward a lock of its own, which leaves the
    /// password's alone, and unlock lifts both.
    #[test]
    fn two_step_codes_work_once_and_wrong_ones_lock() {
        let (_d, mut a) = auth();
        a.totp_check = double;
        let u = a.create_user("dev", "password2", false).unwrap();
        totp(&a, "dev", "1");
        let t = now();
        let step = |a: &Auth, code: &str, at: i64| a.second_step_at(&u, code, "api", "", at, &open);
        assert_eq!(step(&a, CODE, t), Ok("totp"));
        assert!(matches!(step(&a, CODE, t), Err(Refused::Wrong(_))), "used");
        assert_eq!(step(&a, CODE, t + 30), Ok("totp"), "the next step");
        let codes = a.make_recovery_codes(u.id).unwrap();
        assert_eq!(codes.len(), RECOVERY_CODES);
        assert!(
            codes
                .iter()
                .all(|c| c.len() == 11 && c.as_bytes()[5] == b'-')
        );
        let shouted = codes[0].to_uppercase().replace('-', " ");
        assert_eq!(step(&a, &shouted, t), Ok("recovery"));
        assert!(matches!(step(&a, &codes[0], t), Err(Refused::Wrong(_))));
        assert_eq!(step(&a, &codes[1], t), Ok("recovery"));
        // New codes in place of the old.
        let again = a.make_recovery_codes(u.id).unwrap();
        assert!(matches!(step(&a, &codes[2], t), Err(Refused::Wrong(_))));
        // Not confirmed, the app's code is not taken; a recovery code is.
        run(&a, "UPDATE user_totp SET confirmed = NULL");
        assert!(matches!(step(&a, CODE, t + 60), Err(Refused::Wrong(_))));
        assert_eq!(step(&a, &again[0], t), Ok("recovery"));
        // The count so far: four wrong codes, a success between.
        let said: Vec<_> = (0..11).map(|_| step(&a, "000000", t).err()).collect();
        assert_eq!(said[10], Some(Refused::Locked(900)), "{said:?}");
        assert_eq!(step(&a, &again[1], t + 60), Err(Refused::Locked(840)));
        // The password's count is not the codes'.
        assert_eq!(
            a.sign_in_at("dev", "password2", "api", "", t).map(|x| x.1),
            Ok(Step::Done)
        );
        let row: i64 =
            a.db.read(|c| {
                c.query_row(
                    "SELECT count(*) FROM login_locks WHERE user = 'dev#2fa'",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(row, 1);
        assert_eq!(a.unlock("dev").unwrap(), 1);
        assert_eq!(step(&a, &again[1], t + 60), Ok("recovery"));
        // An empty code is wrong.
        assert!(matches!(step(&a, " ", t), Err(Refused::Wrong(_))));
        assert_eq!(recovery_hash("ABCDE-fghij"), recovery_hash("abcde fghij"));
    }

    /// Lane x (P10d): wrong codes count for the user from every address
    /// as well as from each: more than ten, from as many addresses, lock
    /// the user's codes wherever they come from, in one row, which
    /// `pkgpod admin unlock` on the host (another process: the rows
    /// alone) lifts here too. From one address, one lock and one row.
    #[test]
    fn two_step_wrong_codes_lock_the_user_from_every_address() {
        let (_d, mut a) = auth();
        a.totp_check = double;
        let u = a.create_user("dev", "password2", false).unwrap();
        totp(&a, "dev", "1");
        let t = now();
        let step = |a: &Auth, code: &str, addr: &str, at: i64| {
            a.second_step_at(&u, code, "api", addr, at, &open)
        };
        let said: Vec<_> = (0..10)
            .map(|i| step(&a, "000000", &format!("192.0.2.{i}"), t).err())
            .collect();
        let secs = |s| Some(Refused::Wrong(Duration::from_secs(s)));
        assert_eq!(&said[..4], [secs(0), secs(0), secs(1), secs(2)]);
        assert_eq!(said[9], secs(8));
        assert_eq!(
            step(&a, "000000", "192.0.2.10", t),
            Err(Refused::Locked(900))
        );
        assert_eq!(
            step(&a, CODE, "198.51.100.1", t + 60),
            Err(Refused::Locked(840))
        );
        type Lock = (String, String, i64);
        let locks = |a: &Auth| -> Vec<Lock> {
            a.db.read(|c| {
                c.prepare("SELECT user, addr, failures FROM login_locks ORDER BY addr")?
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
        };
        assert_eq!(locks(&a), [("dev#2fa".to_string(), String::new(), 11)]);
        let host = Auth::new(a.db.clone());
        assert_eq!(host.unlock("dev").unwrap(), 1);
        assert_eq!(step(&a, CODE, "198.51.100.1", t + 60), Ok("totp"));
        // Eleven from one address: one lock, of every address.
        for _ in 0..10 {
            assert!(matches!(
                step(&a, "000000", "203.0.113.5", t),
                Err(Refused::Wrong(_))
            ));
        }
        assert_eq!(
            step(&a, "000000", "203.0.113.5", t),
            Err(Refused::Locked(900))
        );
        assert_eq!(locks(&a), [("dev#2fa".to_string(), String::new(), 11)]);
        assert_eq!(a.unlock("dev").unwrap(), 1);
        assert_eq!(step(&a, CODE, "203.0.113.5", t + 90), Ok("totp"));
    }

    /// Lane x (P10d): a typed name no user may have (`dev#2fa`, a space)
    /// is counted under one name for them all, never as a user's codes:
    /// eleven wrong passwords as `dev#2fa` leave dev's code step open,
    /// and while dev's codes are locked that name is told nothing of it.
    #[test]
    fn two_step_a_typed_name_never_reaches_a_user_s_codes() {
        let (_d, mut a) = auth();
        a.totp_check = double;
        let u = a.create_user("dev", "password2", false).unwrap();
        totp(&a, "dev", "1");
        let t = now();
        for _ in 0..11 {
            assert!(
                a.login_at("dev#2fa", "wrong-password", "api", "", t)
                    .is_err()
            );
        }
        assert_eq!(
            a.login_at("dev 2fa", "wrong-password", "api", "", t).err(),
            Some(Refused::Locked(900)),
            "one count for such names"
        );
        assert!(matches!(
            a.login_at("nobody", "wrong-password", "api", "", t),
            Err(Refused::Wrong(_))
        ));
        let step = |a: &Auth, code: &str| a.second_step_at(&u, code, "api", "", t, &open);
        assert_eq!(step(&a, CODE), Ok("totp"));
        a.unlock("dev").unwrap();
        let names = Auth::new(a.db.clone());
        for _ in 0..11 {
            assert!(step(&a, "000000").is_err());
        }
        assert_eq!(step(&a, "000000"), Err(Refused::Locked(900)));
        assert!(matches!(
            names.login_at("dev#2fa", "wrong-password", "api", "", t),
            Err(Refused::Wrong(_))
        ));
    }

    /// A session made at sign-in: one whose second step is to come (or
    /// that may only turn one on) is not taken where a full one is, and
    /// lasts 5 minutes; each says how it was made, from where, by what
    /// (its user agent cut short), and when it was last used.
    #[test]
    fn two_step_sessions_have_a_state() {
        let (_d, a) = auth();
        let u = a.create_user("dev", "password2", false).unwrap();
        let ua = "x".repeat(300);
        let made = |state, addr| {
            a.start_session(
                &u,
                &NewSession {
                    state,
                    method: "password",
                    addr,
                    ua: &ua,
                },
            )
            .unwrap()
            .0
        };
        let pending = made(SessionState::Pending, "192.0.2.1");
        let enroll = made(SessionState::Enroll, "");
        let full = made(SessionState::Full, "");
        assert!(a.session(&pending).is_none());
        assert!(a.session(&enroll).is_none());
        assert_eq!(a.session(&full).unwrap().0.name, "dev");
        let state = |s: &str| a.session_state(s).map(|x| x.2);
        assert_eq!(state(&pending), Some(SessionState::Pending));
        assert_eq!(state(&enroll), Some(SessionState::Enroll));
        assert_eq!(state(&full), Some(SessionState::Full));
        type Row = (String, String, Option<String>, i64, i64, Option<i64>);
        let row = |s: &str| -> Row {
            a.db.read(|c| {
                c.query_row(
                    "SELECT method, ua, addr, expires - created, length(ua), used FROM sessions
                     WHERE hash = ?1",
                    [super::super::sha(s)],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
            })
            .unwrap()
        };
        let (method, _, addr, lasts, ua_len, used) = row(&pending);
        assert_eq!(
            (method.as_str(), addr.as_deref(), lasts, ua_len),
            ("password", Some("192.0.2.1"), STEP_SECS, 200)
        );
        assert!(used.is_some());
        assert_eq!(row(&full).3, 12 * 3600);
        assert_eq!(row(&enroll).2, None);
        // Its last use, to the minute.
        run(&a, "UPDATE sessions SET used = 1");
        a.session(&full).unwrap();
        assert!(row(&full).5.unwrap() > 1);
        // A disabled user's sessions are gone.
        a.set_flags("dev", None, Some(true)).unwrap();
        assert!(a.session_state(&pending).is_none());
    }

    /// Who may destroy: a server admin; one whose admin grant on the
    /// repository (theirs, a team's, on every repository) may; through
    /// a token only one made to that names it. A grant that may not, a
    /// write grant, a publisher token never.
    #[test]
    fn two_step_may_destroy_follows_grants_and_tokens() {
        let (_d, a) = auth();
        run(
            &a,
            "INSERT INTO storages (name, path) VALUES ('main', '/nonexistent');
             INSERT INTO repos (name, format, kind, storage, settings, created)
               VALUES ('hello', 'files', 'hosted', 'main', '{}', 0),
                      ('acme', 'files', 'hosted', 'main', '{}', 0);",
        );
        let boss = a.create_user("boss", "password2", true).unwrap();
        let dev = a.create_user("dev", "password2", false).unwrap();
        let ops = a.create_user("ops", "password2", false).unwrap();
        let caller = |u: &User| Caller {
            user: Some(u.clone()),
            scope: None,
        };
        assert!(a.may_destroy(&caller(&boss), "hello"));
        assert!(!a.may_destroy(&caller(&dev), "hello"));
        a.grant("hello", "user:dev", Role::Write).unwrap();
        assert!(!a.may_destroy(&caller(&dev), "hello"));
        a.grant("hello", "user:dev", Role::Admin).unwrap();
        assert!(a.may_destroy(&caller(&dev), "hello"));
        assert!(!a.may_destroy(&caller(&dev), "acme"));
        run(&a, "UPDATE grants SET destroy = 0");
        assert!(!a.may_destroy(&caller(&dev), "hello"));
        a.create_team("crew", Some("ops")).unwrap();
        a.grant("*", "team:crew", Role::Admin).unwrap();
        assert!(a.may_destroy(&caller(&ops), "acme"));
        // Through a token: its destroy, and the repositories it names.
        let (t, info) = a
            .create_token(
                "boss",
                "t",
                &["hello".into()],
                Role::Admin,
                None,
                TokenKind::User,
            )
            .unwrap();
        let c = a.token(&t).unwrap();
        let s = c.scope.as_ref().unwrap();
        assert_eq!((s.id, s.destroy), (Some(info.id), false));
        assert!(!a.may_destroy(&c, "hello"));
        run(&a, "UPDATE tokens SET destroy = 1");
        let c = a.token(&t).unwrap();
        assert!(c.scope.as_ref().unwrap().destroy);
        assert!(a.may_destroy(&c, "hello"));
        assert!(!a.may_destroy(&c, "acme"));
        assert!(!a.may_destroy(&Caller::anonymous(), "hello"));
        let publisher = Caller {
            user: Some(boss.clone()),
            scope: Some(crate::auth::Scope {
                destroy: true,
                publisher: Some("trust:ci".into()),
                ..Default::default()
            }),
        };
        assert!(!a.may_destroy(&publisher, "hello"));
    }

    /// A master token makes host tokens and reads nothing: refused as an
    /// unknown token is, as a password too; a host token reads as its
    /// master's, listed with it.
    #[test]
    fn two_step_master_tokens_are_refused_and_host_tokens_read() {
        let (_d, a) = auth();
        a.create_user("dev", "password2", false).unwrap();
        let (t, _) = a
            .create_token("dev", "fleet", &[], Role::Read, None, TokenKind::Master)
            .unwrap();
        assert!(a.token(&t).is_none());
        let (h, _) = a
            .create_token("dev", "web1", &[], Role::Read, None, TokenKind::User)
            .unwrap();
        run(
            &a,
            "UPDATE tokens SET kind = 'host', host = 'web1',
               parent = (SELECT id FROM tokens WHERE name = 'fleet')
             WHERE name = 'web1'",
        );
        assert!(a.token(&h).is_some());
        let listed = a.tokens(Some("dev")).unwrap();
        let kinds: Vec<&str> = listed.iter().map(|t| t.kind.as_str()).collect();
        assert_eq!(kinds, ["master"]);
        let hosts = listed[0].hosts.as_ref().unwrap();
        assert_eq!(hosts[0].host.as_deref(), Some("web1"));
        assert!(a.login_at("dev", &t, "api", "", now()).is_err());
    }

    /// The API's login and the console's form, through the router, the
    /// authenticator's check a double: a token for a password alone, or
    /// with a second step's code (once), refused with the codes that say
    /// what is missing; HTTP Basic refuses a two-step user's password.
    mod http {
        use axum::Router;
        use axum::body::Body;
        use axum::http::{Request, StatusCode, header};
        use serde_json::{Value, json};
        use tower::ServiceExt;

        use super::*;

        fn app() -> (tempfile::TempDir, Arc<App>) {
            let d = tempfile::tempdir().unwrap();
            let cfg = crate::Config {
                data_dir: d.path().join("data"),
                ..Default::default()
            };
            (d, App::open_with_totp(cfg, double).unwrap())
        }

        /// `method path` with JSON `body` (none when null), as `basic`
        /// or `bearer` if given: its status, headers and JSON.
        async fn send(
            r: &Router,
            method: &str,
            path: &str,
            body: Value,
            basic: Option<(&str, &str)>,
            bearer: Option<&str>,
        ) -> (StatusCode, axum::http::HeaderMap, Value) {
            use base64::Engine as _;
            let mut req = Request::builder().method(method).uri(path);
            if let Some((u, p)) = basic {
                let b = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
                req = req.header(header::AUTHORIZATION, format!("Basic {b}"));
            }
            if let Some(t) = bearer {
                req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
            }
            let body = if body.is_null() {
                Body::empty()
            } else {
                req = req.header(header::CONTENT_TYPE, "application/json");
                Body::from(body.to_string())
            };
            let a = r.clone().oneshot(req.body(body).unwrap()).await.unwrap();
            let (st, h) = (a.status(), a.headers().clone());
            let b = axum::body::to_bytes(a.into_body(), 1 << 20).await.unwrap();
            (st, h, serde_json::from_slice(&b).unwrap_or(Value::Null))
        }

        async fn login(r: &Router, body: Value) -> (StatusCode, Value) {
            let (st, _, v) = send(r, "POST", "/api/v1/login", body, None, None).await;
            (st, v)
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn two_step_login_api_and_basic() {
            let (_d, app) = app();
            let r = crate::web::router(app.clone());
            app.auth
                .create_user("hello", "hello-password", false)
                .unwrap();
            let dev = app.auth.create_user("dev", "dev-password", false).unwrap();
            app.auth.create_user("boss", "boss-password", true).unwrap();
            let sealed = app.seal_for(Bound::Seed(dev.id), SEED).unwrap();
            app.db
                .write(|tx| {
                    tx.execute(
                        "INSERT INTO user_totp (user, seed, confirmed, created) VALUES (?1, ?2, 1, 1)",
                        params![dev.id, sealed],
                    )
                })
                .unwrap();

            // A password alone: a login token, write unless asked.
            let (st, v) = login(&r, json!({"user": "hello", "password": "hello-password"})).await;
            assert_eq!(st, StatusCode::CREATED, "{v}");
            let info = &v["info"];
            assert_eq!(
                (&info["kind"], &info["role"], &info["name"]),
                (&json!("login"), &json!("write"), &json!("cli"))
            );
            let token = v["token"].as_str().unwrap().to_string();
            let (st, _, me) = send(&r, "GET", "/api/v1/me", Value::Null, None, Some(&token)).await;
            assert_eq!((st, &me["user"]["name"]), (StatusCode::OK, &json!("hello")));
            let body = json!({"user": "hello", "password": "hello-password", "name": "cli acme",
                              "admin": true});
            let (st, v) = login(&r, body).await;
            assert_eq!(st, StatusCode::CREATED, "{v}");
            assert_eq!(
                (&v["info"]["role"], &v["info"]["name"]),
                (&json!("admin"), &json!("cli acme"))
            );
            // A token is not a password here.
            let (st, v) = login(&r, json!({"user": "hello", "password": token})).await;
            assert_eq!(
                (st, &v["code"]),
                (StatusCode::UNAUTHORIZED, &json!("unauthorized"))
            );
            let (st, v) = login(&r, json!({"user": "hello", "password": "wrong"})).await;
            assert_eq!(
                (st, &v["code"]),
                (StatusCode::UNAUTHORIZED, &json!("unauthorized"))
            );
            let (st, v) = login(&r, json!({"user": "hello", "password": "x", "bogus": 1})).await;
            assert_eq!(
                (st, &v["code"]),
                (StatusCode::UNPROCESSABLE_ENTITY, &json!("unknown_field"))
            );

            // Two steps: the code asked for, taken once.
            let pw = json!({"user": "dev", "password": "dev-password"});
            let (st, v) = login(&r, pw.clone()).await;
            assert_eq!(
                (st, &v["code"]),
                (StatusCode::UNAUTHORIZED, &json!("second_factor"))
            );
            assert_eq!(
                v["error"],
                "Enter the code from your authenticator app or a recovery code."
            );
            let with = |code: &str| {
                let mut b = pw.clone();
                b["code"] = json!(code);
                b
            };
            let (st, v) = login(&r, with(CODE)).await;
            assert_eq!(st, StatusCode::CREATED, "{v}");
            let token = v["token"].as_str().unwrap().to_string();
            let (st, v) = login(&r, with(CODE)).await;
            assert_eq!(
                (st, &v["code"]),
                (StatusCode::UNAUTHORIZED, &json!("second_factor")),
                "used"
            );
            let codes = app.auth.make_recovery_codes(dev.id).unwrap();
            let (st, v) = login(&r, with(&codes[0])).await;
            assert_eq!(st, StatusCode::CREATED, "{v}");
            let (st, v) = login(&r, with(&codes[0])).await;
            assert_eq!(
                (st, &v["code"]),
                (StatusCode::UNAUTHORIZED, &json!("second_factor"))
            );
            // A wrong password says so, before any code.
            let (st, v) = login(
                &r,
                json!({"user": "dev", "password": "wrong", "code": CODE}),
            )
            .await;
            assert_eq!(
                (st, &v["code"]),
                (StatusCode::UNAUTHORIZED, &json!("unauthorized"))
            );
            let rows = app.auth.audit_log(50).unwrap();
            let said: Vec<&str> = rows
                .iter()
                .filter(|r| r["action"] == "login" && r["target"] == "dev")
                .filter_map(|r| r["detail"].as_str())
                .collect();
            assert_eq!(said, ["api, recovery", "api, totp"], "{rows:?}");

            // HTTP Basic: the password refused, the token taken.
            let (st, h, v) = send(
                &r,
                "GET",
                "/api/v1/me",
                Value::Null,
                Some(("dev", "dev-password")),
                None,
            )
            .await;
            assert_eq!(
                (st, &v["code"]),
                (StatusCode::UNAUTHORIZED, &json!("token_required"))
            );
            assert_eq!(
                v["error"],
                "This account signs in in two steps or at a directory: use a token instead of the password."
            );
            assert!(h.contains_key(header::WWW_AUTHENTICATE));
            let (st, _, me) = send(&r, "GET", "/api/v1/me", Value::Null, None, Some(&token)).await;
            assert_eq!((st, &me["user"]["name"]), (StatusCode::OK, &json!("dev")));
            let (st, _, _) = send(
                &r,
                "GET",
                "/api/v1/me",
                Value::Null,
                Some(("hello", "hello-password")),
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);

            // To turn it on first: 403 at the login, 401 at Basic.
            crate::auth::keys::set_setting(&app.db, "two_factor", Some("admins")).unwrap();
            let (st, v) = login(&r, json!({"user": "boss", "password": "boss-password"})).await;
            assert_eq!(
                (st, &v["code"]),
                (StatusCode::FORBIDDEN, &json!("second_factor_setup"))
            );
            assert_eq!(v["error"], "Turn on two-step sign-in in the console first.");
            let (st, _, v) = send(
                &r,
                "GET",
                "/api/v1/me",
                Value::Null,
                Some(("boss", "boss-password")),
                None,
            )
            .await;
            assert_eq!(
                (st, &v["code"]),
                (StatusCode::UNAUTHORIZED, &json!("token_required"))
            );
            let (st, _) = login(&r, json!({"user": "hello", "password": "hello-password"})).await;
            assert_eq!(st, StatusCode::CREATED, "not an admin");

            // The console: a session for the second step alone, 5
            // minutes, and the page that asks for it.
            for (user, state) in [
                ("dev", SessionState::Pending),
                ("boss", SessionState::Enroll),
            ] {
                let form = format!("user={user}&password={user}-password&csrf=abc");
                let req = Request::builder()
                    .method("POST")
                    .uri("/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, "pkgpod_login=abc")
                    .header(header::USER_AGENT, "hello-browser")
                    .body(Body::from(form))
                    .unwrap();
                let a = r.clone().oneshot(req).await.unwrap();
                assert_eq!(a.status(), StatusCode::SEE_OTHER, "{user}");
                assert_eq!(a.headers()[header::LOCATION], "/login/second");
                let sid = a
                    .headers()
                    .get_all(header::SET_COOKIE)
                    .iter()
                    .filter_map(|c| c.to_str().ok())
                    .find_map(|c| c.strip_prefix("pkgpod_session="))
                    .unwrap()
                    .to_string();
                assert!(sid.contains("Max-Age=300"), "{sid}");
                let sid = sid.split(';').next().unwrap();
                assert_eq!(app.auth.session_state(sid).unwrap().2, state);
                assert!(app.auth.session(sid).is_none());
                let (st, _, me) = {
                    let req = Request::builder()
                        .uri("/api/v1/me")
                        .header(header::COOKIE, format!("pkgpod_session={sid}"))
                        .body(Body::empty())
                        .unwrap();
                    let a = r.clone().oneshot(req).await.unwrap();
                    let st = a.status();
                    let b = axum::body::to_bytes(a.into_body(), 1 << 20).await.unwrap();
                    (
                        st,
                        (),
                        serde_json::from_slice::<Value>(&b).unwrap_or(Value::Null),
                    )
                };
                assert!(st != StatusCode::OK || me["user"].is_null(), "{st} {me}");
            }
        }
        /// A password change checks the current password alone, from a
        /// session that took both steps; not with a token of a two-step
        /// user, nor (lane x, P10d) of one the policy sends to turn it on
        /// first. One who has no password sets one from a session.
        #[tokio::test(flavor = "multi_thread")]
        async fn two_step_password_change_asks_no_second_step() {
            let (_d, app) = app();
            let r = crate::web::router(app.clone());
            let dev = app.auth.create_user("dev", "dev-password", false).unwrap();
            let ext = app.auth.create_user("ext", "ext-password", false).unwrap();
            key(&app.auth, "dev");
            app.db
                .write(|tx| tx.execute("UPDATE users SET password = NULL WHERE name = 'ext'", []))
                .unwrap();
            let session = |u: &User| {
                let s = NewSession {
                    state: SessionState::Full,
                    method: "password",
                    addr: "",
                    ua: "",
                };
                app.auth.start_session(u, &s).unwrap()
            };
            let change = |sid: Option<(String, String)>, bearer: Option<String>, body: Value| {
                let r = r.clone();
                async move {
                    let mut req = Request::builder()
                        .method("POST")
                        .uri("/api/v1/me/password")
                        .header(header::CONTENT_TYPE, "application/json");
                    if let Some((sid, csrf)) = sid {
                        req = req
                            .header(header::COOKIE, format!("pkgpod_session={sid}"))
                            .header("x-csrf-token", csrf);
                    }
                    if let Some(t) = bearer {
                        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
                    }
                    let a = r
                        .oneshot(req.body(Body::from(body.to_string())).unwrap())
                        .await
                        .unwrap();
                    a.status()
                }
            };
            let (t, _) = app
                .auth
                .create_token("dev", "t", &[], Role::Write, None, TokenKind::User)
                .unwrap();
            let body = json!({"old": "dev-password", "new": "dev-password-2"});
            assert_eq!(
                change(None, Some(t), body.clone()).await,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                change(Some(session(&dev)), None, body).await,
                StatusCode::NO_CONTENT
            );
            assert_eq!(
                app.auth
                    .sign_in("dev", "dev-password-2", "api", "")
                    .map(|x| x.1),
                Ok(Step::Second)
            );
            let (t, _) = app
                .auth
                .create_token("ext", "t", &[], Role::Write, None, TokenKind::User)
                .unwrap();
            let body = json!({"new": "ext-password-2"});
            assert_eq!(
                change(None, Some(t), body.clone()).await,
                StatusCode::FORBIDDEN
            );
            assert!(app.auth.sign_in("ext", "", "api", "").is_err());
            assert_eq!(
                change(Some(session(&ext)), None, body).await,
                StatusCode::NO_CONTENT
            );
            assert_eq!(
                app.auth
                    .sign_in("ext", "ext-password-2", "api", "")
                    .map(|x| x.1),
                Ok(Step::Done)
            );
            // To turn it on first: not with a token, the password right.
            let (t, _) = app
                .auth
                .create_token("ext", "t2", &[], Role::Write, None, TokenKind::User)
                .unwrap();
            crate::auth::keys::set_setting(&app.db, "two_factor", Some("everyone")).unwrap();
            let body = json!({"old": "ext-password-2", "new": "ext-password-3"});
            assert_eq!(change(None, Some(t), body).await, StatusCode::FORBIDDEN);
            assert_eq!(
                app.auth
                    .sign_in("ext", "ext-password-2", "api", "")
                    .map(|x| x.1),
                Ok(Step::Enroll)
            );
        }
    }
}
