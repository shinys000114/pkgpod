// SPDX-License-Identifier: AGPL-3.0-only

//! One's console sessions (lane a, P10b): listed, ended one by one or
//! all but the one asking; all of a user's ended by a server admin.
//! A session is named by an opaque id (the first bytes of its stored
//! hash, in hex): never by its cookie.

use pkgpod_base::now;
use rusqlite::params;
use serde::Serialize;

use super::{Auth, sha};
use crate::Result;

/// The opaque id of a session's row, in SQL.
const ID: &str = "lower(hex(substr(hash, 1, 8)))";

/// A console session as its user sees it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: String,
    pub created: i64,
    /// When it was last used, to the minute.
    pub used: Option<i64>,
    pub addr: Option<String>,
    pub ua: Option<String>,
    /// How it signed in: password, totp, recovery, webauthn, ...
    pub method: String,
    /// pending (its second step to come), enroll or full.
    pub state: String,
    /// The session asking.
    pub current: bool,
}

impl Auth {
    /// The sessions of user `user` (its id) not expired, the latest
    /// first; `current` (a cookie value) marked.
    pub fn sessions_of(&self, user: i64, current: Option<&str>) -> Result<Vec<SessionInfo>> {
        let cur = current.map(sha).unwrap_or_default();
        Ok(self.db.read(|c| {
            let mut st = c.prepare(&format!(
                "SELECT {ID}, created, used, addr, ua, method, state, hash = ?2
                 FROM sessions WHERE user = ?1 AND expires > ?3
                 ORDER BY created DESC, hash"
            ))?;
            st.query_map(params![user, cur, now()], |r| {
                Ok(SessionInfo {
                    id: r.get(0)?,
                    created: r.get(1)?,
                    used: r.get(2)?,
                    addr: r.get(3)?,
                    ua: r.get(4)?,
                    method: r.get(5)?,
                    state: r.get(6)?,
                    current: r.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }

    /// Ends session `id` (its opaque id) of user `user`: whether it was
    /// there.
    pub fn end_session_of(&self, user: i64, id: &str) -> Result<bool> {
        let n = self.db.write(|tx| {
            tx.execute(
                &format!("DELETE FROM sessions WHERE user = ?1 AND {ID} = lower(?2)"),
                params![user, id],
            )
        })?;
        Ok(n > 0)
    }

    /// Ends every session of user `user` but `keep` (a cookie value):
    /// how many.
    pub fn end_sessions_of(&self, user: i64, keep: Option<&str>) -> Result<usize> {
        let keep = keep.map(sha).unwrap_or_default();
        Ok(self.db.write(|tx| {
            tx.execute(
                "DELETE FROM sessions WHERE user = ?1 AND hash != ?2",
                params![user, keep],
            )
        })?)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pkgpod_base::db::Db;

    use crate::auth::{Auth, NewSession, SessionState};

    /// Sessions are listed with the one asking marked, ended by their
    /// opaque id (of their own user only), and all but one.
    #[test]
    fn sessions_are_listed_and_ended() {
        let d = tempfile::tempdir().unwrap();
        let db = Arc::new(Db::open(&d.path().join("t.db")).unwrap());
        crate::schema::migrate(&db).unwrap();
        pkgpod_engine::schema::migrate(&db).unwrap();
        let a = Auth::new(db);
        a.create_user("hello", "hello-password-1", false).unwrap();
        a.create_user("acme", "acme-password-1", false).unwrap();
        let hello = a.user("hello").unwrap();
        let acme = a.user("acme").unwrap();
        let start = |u: &crate::auth::User| {
            let s = NewSession {
                state: SessionState::Full,
                method: "password",
                addr: "127.0.0.1",
                ua: "curl",
            };
            a.start_session(u, &s).unwrap().0
        };
        let (one, two, three) = (start(&hello), start(&hello), start(&hello));
        let other = start(&acme);
        let all = a.sessions_of(hello.id, Some(&one)).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all.iter().filter(|s| s.current).count(), 1);
        let mine = all.iter().find(|s| s.current).unwrap();
        assert_eq!(mine.id.len(), 16);
        assert_eq!(
            (mine.method.as_str(), mine.state.as_str()),
            ("password", "full")
        );
        // Not another user's.
        assert!(!a.end_session_of(acme.id, &mine.id).unwrap());
        let not_mine = all.iter().find(|s| !s.current).unwrap();
        assert!(a.end_session_of(hello.id, &not_mine.id).unwrap());
        assert_eq!(a.sessions_of(hello.id, None).unwrap().len(), 2);
        assert_eq!(a.end_sessions_of(hello.id, Some(&one)).unwrap(), 1);
        assert!(a.session(&one).is_some());
        assert!(a.session(&two).is_none() && a.session(&three).is_none());
        assert!(a.session(&other).is_some());
        assert_eq!(a.end_sessions_of(hello.id, None).unwrap(), 1);
        assert!(a.session(&one).is_none());
    }
}
