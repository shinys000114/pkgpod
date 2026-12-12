// SPDX-License-Identifier: AGPL-3.0-only

//! Device logins (`pkgpod login --device`, the device flow of RFC
//! 8628): a device asks for a code ([`Auth::device_start`]), a person
//! signed in to the console types its short code at `/device`, sees
//! what asks, and approves or denies it ([`Auth::device_decide`]); the
//! device, asking every [`INTERVAL`] seconds ([`Auth::device_poll`]),
//! gets a login token of the one who approved, once. A code lives
//! [`LIFE`] seconds; only the hash of the device's code is kept.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

use super::*;

/// Seconds a device's code works.
pub const LIFE: i64 = 600;
/// Seconds a device waits between two asks.
pub const INTERVAL: i64 = 5;
/// The letters of a code a person types: no vowel (no word is made by
/// chance), none that looks like a digit.
const LETTERS: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
/// The device logins under way at most: past them, a new one waits.
const UNDER_WAY: i64 = 10_000;
/// Lane y (P10d): the device logins under way from one client address
/// at most (where the address is known): past them, a new one from it
/// waits, and one client cannot shut device login off for everyone.
const UNDER_WAY_PER_ADDR: i64 = 20;
/// The longest name a device gives.
pub const MAX_NAME: usize = 100;

/// When each device code (by its hash) last asked: one that asks again
/// sooner than [`INTERVAL`] is told to slow down. In memory: a restart
/// forgets it, which costs a device one ask too soon at most.
static ASKED: LazyLock<Mutex<HashMap<Vec<u8>, Instant>>> = LazyLock::new(Default::default);

/// A device login asked for: the device's code (its secret) and the
/// code a person types.
#[derive(Debug, Clone)]
pub struct NewDevice {
    pub device_code: String,
    pub user_code: String,
}

/// A device login as the console shows it.
#[derive(Debug, Clone)]
pub struct Asked {
    pub user_code: String,
    /// The name it gave: its token's is `device <name>`.
    pub name: String,
    /// The client address it asked from, where the server knew it.
    pub addr: Option<String>,
    pub created: i64,
    pub expires: i64,
}

/// What a device's ask finds ([`Auth::device_poll`]).
#[derive(Debug)]
pub enum Poll {
    /// Nobody has approved or denied it yet.
    Pending,
    /// It asked again too soon.
    SlowDown,
    /// Denied (or its approver is disabled since).
    Denied,
    /// Its code expired, or was used, or is none.
    Expired,
    /// Approved by this user, for a device of this name: its token is
    /// made now, once.
    Approved(User, String),
}

/// The code a person typed, as kept: eight letters of [`LETTERS`] as
/// `ABCD-EFGH`, whatever the case, dashes and spaces. None for
/// anything else.
pub fn user_code_of(typed: &str) -> Option<String> {
    let letters: String = typed
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let ok = letters.len() == 8 && letters.bytes().all(|b| LETTERS.contains(&b));
    ok.then(|| format!("{}-{}", &letters[..4], &letters[4..]))
}

/// A new code a person types.
fn new_user_code() -> String {
    let mut out = String::with_capacity(9);
    while out.len() < 9 {
        for b in rand::random::<[u8; 16]>() {
            // 240 is 12 * 20: the bytes above it would favour the first
            // letters.
            if b < 240 && out.len() < 9 {
                if out.len() == 4 {
                    out.push('-');
                }
                out.push(LETTERS[usize::from(b % 20)] as char);
            }
        }
    }
    out
}

/// A device's name, as its token's takes it.
fn device_name(name: &str) -> Result<String> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > MAX_NAME || n.chars().any(char::is_control) {
        return Err(Error::field(
            "name",
            format!("a device's name: 1 to {MAX_NAME} characters, none a control character"),
        ));
    }
    Ok(n.to_string())
}

impl Auth {
    /// A device login for a device named `name`, asked from client
    /// address `addr` ("" where not known): its codes, for [`LIFE`]
    /// seconds.
    pub fn device_start(&self, name: &str, addr: &str) -> Result<NewDevice> {
        let name = device_name(name)?;
        let device_code = random_hex(20);
        let t = now();
        let addr = (!addr.is_empty()).then_some(addr);
        for _ in 0..5 {
            let user_code = new_user_code();
            let made = self.db.write(|tx| {
                tx.execute("DELETE FROM device_codes WHERE expires <= ?1", [t])?;
                let n: i64 = tx.query_row("SELECT count(*) FROM device_codes", [], |r| r.get(0))?;
                if n >= UNDER_WAY {
                    return Ok(None);
                }
                if let Some(a) = addr {
                    let mine: i64 = tx.query_row(
                        "SELECT count(*) FROM device_codes WHERE addr = ?1",
                        [a],
                        |r| r.get(0),
                    )?;
                    if mine >= UNDER_WAY_PER_ADDR {
                        return Ok(Some(None));
                    }
                }
                let n = tx.execute(
                    "INSERT INTO device_codes (hash, user_code, name, created, expires, addr)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT (user_code) DO NOTHING",
                    params![sha(&device_code), user_code, name, t, t + LIFE, addr],
                )?;
                Ok::<_, rusqlite::Error>(Some(Some(n == 1)))
            })?;
            match made {
                None => {
                    return Err(Error::Conflict(
                        "too many device logins are under way: try again in a few minutes".into(),
                    ));
                }
                Some(None) => {
                    return Err(Error::Conflict(format!(
                        "too many device logins are under way from your address (at most \
                         {UNDER_WAY_PER_ADDR}): finish or wait for those, a few minutes at most"
                    )));
                }
                Some(Some(true)) => {
                    return Ok(NewDevice {
                        device_code,
                        user_code,
                    });
                }
                Some(Some(false)) => continue,
            }
        }
        Err(Error::Conflict(
            "no free code for a device login: try again".into(),
        ))
    }

    /// The device login waiting for code `user_code` (as typed), if one
    /// does: neither approved nor denied, not expired.
    pub fn device_asked(&self, user_code: &str) -> Result<Option<Asked>> {
        let Some(code) = user_code_of(user_code) else {
            return Ok(None);
        };
        Ok(self.db.read(|c| {
            c.query_row(
                "SELECT user_code, name, addr, created, expires FROM device_codes
                 WHERE user_code = ?1 AND state = 'pending' AND expires > ?2",
                params![code, now()],
                |r| {
                    Ok(Asked {
                        user_code: r.get(0)?,
                        name: r.get(1)?,
                        addr: r.get(2)?,
                        created: r.get(3)?,
                        expires: r.get(4)?,
                    })
                },
            )
            .optional()
        })?)
    }

    /// Approves (`approve`) or denies the device login waiting for code
    /// `user_code`, as `user`: what it was.
    pub fn device_decide(&self, user_code: &str, user: &User, approve: bool) -> Result<Asked> {
        let gone = || {
            Error::NotFound(format!(
                "no device waits for code {}: it may have expired; start again on the device",
                user_code.trim()
            ))
        };
        let asked = self.device_asked(user_code)?.ok_or_else(gone)?;
        let state = if approve { "approved" } else { "denied" };
        let n = self.db.write(|tx| {
            tx.execute(
                "UPDATE device_codes SET state = ?1, user = ?2
                 WHERE user_code = ?3 AND state = 'pending' AND expires > ?4",
                params![state, user.id, asked.user_code, now()],
            )
        })?;
        if n == 0 {
            return Err(gone());
        }
        Ok(asked)
    }

    /// What a device asking with its code `device_code` gets. An
    /// approved one is taken: its token is made once ([`Poll::Approved`]).
    pub fn device_poll(&self, device_code: &str) -> Result<Poll> {
        let h = sha(device_code);
        let t = now();
        // Lane y (P10d): read, and written only to take an approved code
        // or drop an expired one; a code that is none is not remembered.
        let row: Option<(i64, String, String, Option<i64>, i64)> = self.db.read(|c| {
            c.query_row(
                "SELECT id, state, name, user, expires FROM device_codes WHERE hash = ?1",
                [&h],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
        })?;
        let Some((id, state, name, user, expires)) = row else {
            return Ok(Poll::Expired);
        };
        if expires <= t {
            self.db
                .write(|tx| tx.execute("DELETE FROM device_codes WHERE id = ?1", [id]))?;
            return Ok(Poll::Expired);
        }
        if state == "pending" {
            let mut asked = ASKED.lock().unwrap_or_else(|e| e.into_inner());
            let at = Instant::now();
            asked.retain(|_, when| at.duration_since(*when).as_secs() < LIFE as u64);
            // A second of leeway: a device that waits its interval may
            // be seen a little early.
            let soon = asked
                .get(&h)
                .is_some_and(|when| at.duration_since(*when).as_secs() < (INTERVAL - 1) as u64);
            asked.insert(h, at);
            return Ok(if soon { Poll::SlowDown } else { Poll::Pending });
        }
        // Approved: taken now, by this ask alone, so that a code works
        // once.
        if state == "approved" {
            let took = self.db.write(|tx| {
                tx.execute(
                    "DELETE FROM device_codes WHERE id = ?1 AND state = 'approved'",
                    [id],
                )
            })?;
            if took == 0 {
                return Ok(Poll::Expired);
            }
        }
        Ok(match (state.as_str(), user) {
            ("approved", Some(id)) => {
                let u = self.db.read(|c| {
                    c.query_row(
                        "SELECT id, name, admin, disabled, created FROM users WHERE id = ?1",
                        [id],
                        row_user,
                    )
                    .optional()
                })?;
                match u {
                    Some(u) if !u.disabled => Poll::Approved(u, name),
                    _ => Poll::Denied,
                }
            }
            _ => Poll::Denied,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth() -> (tempfile::TempDir, Auth) {
        let d = tempfile::tempdir().unwrap();
        let db = Arc::new(Db::open(&d.path().join("t.db")).unwrap());
        crate::schema::migrate(&db).unwrap();
        pkgpod_engine::schema::migrate(&db).unwrap();
        let a = Auth::new(db);
        a.create_user("dev", "dev-password-1", false).unwrap();
        (d, a)
    }

    /// A code a person types is eight letters, read whatever its case
    /// and dashes; a new one is of that shape.
    #[test]
    fn device_user_codes_are_eight_letters() {
        assert_eq!(user_code_of("bcdf-ghjk").as_deref(), Some("BCDF-GHJK"));
        assert_eq!(user_code_of(" BCDFGHJK ").as_deref(), Some("BCDF-GHJK"));
        for bad in ["BCDF-GHJ", "ABCD-EFGH", "BCDF-GHJK1", "", "BCDF_GHJK"] {
            assert_eq!(user_code_of(bad), None, "{bad}");
        }
        for _ in 0..50 {
            let c = new_user_code();
            assert_eq!(user_code_of(&c).as_deref(), Some(c.as_str()), "{c}");
        }
    }

    /// Pending until approved, then the approver's once; denied stays
    /// denied; one asked too soon is told to slow down; an unknown or
    /// used code is expired.
    #[test]
    fn device_flow_pends_then_gives_once() {
        let (_d, a) = auth();
        let dev = a.user("dev").unwrap();
        let n = a.device_start("laptop", "192.0.2.9").unwrap();
        let asked = a
            .device_asked(&n.user_code.to_lowercase())
            .unwrap()
            .unwrap();
        assert_eq!(
            (asked.name.as_str(), asked.addr.as_deref()),
            ("laptop", Some("192.0.2.9"))
        );
        assert!(matches!(
            a.device_poll(&n.device_code).unwrap(),
            Poll::Pending
        ));
        assert!(matches!(
            a.device_poll(&n.device_code).unwrap(),
            Poll::SlowDown
        ));
        a.device_decide(&n.user_code, &dev, true).unwrap();
        assert!(
            a.device_decide(&n.user_code, &dev, false).is_err(),
            "decided"
        );
        match a.device_poll(&n.device_code).unwrap() {
            Poll::Approved(u, name) => {
                assert_eq!((u.name.as_str(), name.as_str()), ("dev", "laptop"))
            }
            p => panic!("{p:?}"),
        }
        assert!(
            matches!(a.device_poll(&n.device_code).unwrap(), Poll::Expired),
            "once"
        );
        let no = a.device_start("other", "").unwrap();
        a.device_decide(&no.user_code, &dev, false).unwrap();
        assert!(matches!(
            a.device_poll(&no.device_code).unwrap(),
            Poll::Denied
        ));
        assert!(matches!(a.device_poll("nothing").unwrap(), Poll::Expired));
        assert!(a.device_start(" ", "").is_err());
    }

    /// Lane y (P10d): one client address holds a few device logins
    /// under way at most; other addresses, and clients whose address is
    /// not known, still start one.
    #[test]
    fn device_logins_are_capped_per_address() {
        let (_d, a) = auth();
        for i in 0..UNDER_WAY_PER_ADDR {
            a.device_start(&format!("d{i}"), "192.0.2.9").unwrap();
        }
        let e = a.device_start("one more", "192.0.2.9").unwrap_err();
        assert!(e.to_string().contains("from your address"), "{e}");
        a.device_start("elsewhere", "198.51.100.1").unwrap();
        a.device_start("unknown", "").unwrap();
    }

    /// Lane y (P10d): a code approved by a user who is disabled before
    /// the device takes it is gone, so letting the user back in does not
    /// pay it out.
    #[test]
    fn device_codes_of_a_disabled_user_go() {
        let (_d, a) = auth();
        let dev = a.user("dev").unwrap();
        let n = a.device_start("laptop", "").unwrap();
        a.device_decide(&n.user_code, &dev, true).unwrap();
        a.set_flags("dev", None, Some(true)).unwrap();
        a.set_flags("dev", None, Some(false)).unwrap();
        assert!(matches!(
            a.device_poll(&n.device_code).unwrap(),
            Poll::Expired
        ));
    }
}
