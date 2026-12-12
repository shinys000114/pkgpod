// SPDX-License-Identifier: AGPL-3.0-only

//! Host tokens: a user's master token (kind `master`, made by token
//! create) makes, for each host it is given, a token of role read
//! (kind `host`) that reads what the master names and lasts no longer;
//! asked again for a host, the host's token made before goes. A master
//! token does nothing else: every other route refuses it as an unknown
//! token ([`Auth::token`]). Deleting it deletes its hosts' tokens (the
//! foreign key's cascade), as deleting its user does.

use super::*;

/// The longest host name taken.
pub const MAX_HOST: usize = 253;

/// A host's name as a host token keeps it: lower case, of letters,
/// digits, `.`, `-` and `_`, not starting with `-` or `.`.
pub fn host_name(host: &str) -> Result<String> {
    let h = host.trim().to_ascii_lowercase();
    let ok = !h.is_empty()
        && h.len() <= MAX_HOST
        && !h.starts_with(['-', '.'])
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if !ok {
        return Err(Error::field(
            "host",
            format!(
                "host {:?}: a host name of letters, digits, '.', '-' and '_' ({MAX_HOST} at most)",
                host.trim()
            ),
        ));
    }
    Ok(h)
}

/// A master token that works, as [`Auth::master`] finds it.
#[derive(Debug, Clone)]
pub struct Master {
    pub id: i64,
    pub user: User,
    /// What it names, as its host tokens will.
    pub repos: Vec<String>,
    pub expires: Option<i64>,
}

impl Auth {
    /// The master token `token` is, sent from client address `addr`
    /// ("" where not known): one of a user not disabled, not expired.
    /// Anything else is a failed login, as an unknown token is
    /// ([`Auth::token_at`]).
    pub fn master(&self, token: &str, addr: &str) -> Option<Master> {
        let m = self.master_of(token, addr);
        if m.is_none() {
            self.login_failed("", "tokens", "api");
        }
        m
    }

    fn master_of(&self, token: &str, addr: &str) -> Option<Master> {
        if !well_formed(token) {
            return None;
        }
        let t = now();
        let (user, id, repos, expires): (User, i64, String, Option<i64>) = self
            .db
            .read(|c| {
                c.query_row(
                    "SELECT u.id, u.name, u.admin, u.disabled, u.created, t.id, t.repos, t.expires
                     FROM tokens t JOIN users u ON u.id = t.user
                     WHERE t.hash = ?1 AND t.kind = 'master'",
                    [sha(token)],
                    |r| Ok((row_user(r)?, r.get(5)?, r.get(6)?, r.get(7)?)),
                )
                .optional()
            })
            .ok()??;
        if user.disabled || expires.is_some_and(|e| e <= t) {
            return None;
        }
        let addr = (!addr.is_empty()).then_some(addr);
        let _ = self.db.try_write(|tx| {
            tx.execute(
                "UPDATE tokens SET used = ?1, used_addr = ?2 WHERE id = ?3",
                params![t, addr, id],
            )
        });
        Some(Master {
            id,
            user,
            repos: serde_json::from_str(&repos).unwrap_or_default(),
            expires,
        })
    }

    /// Makes master `m`'s token for host `host` ([`host_name`]): role
    /// read, what the master names, until the master expires, or
    /// `expires_days` from now if sooner. The host's token made before
    /// goes in the same change. The token (shown once), its record, and
    /// whether one was replaced.
    pub fn host_token(
        &self,
        m: &Master,
        host: &str,
        expires_days: Option<i64>,
    ) -> Result<(String, TokenInfo, bool)> {
        let host = host_name(host)?;
        if let Some(d) = expires_days
            && !(1..=pkgpod_engine::settings::DAYS).contains(&d)
        {
            return Err(Error::field(
                "expires_days",
                format!(
                    "expires_days {d}: 1 to {} (left out: as the master token)",
                    pkgpod_engine::settings::DAYS
                ),
            ));
        }
        let t = now();
        let mut expires = expires_days.map(|d| t + d * 86400);
        if let Some(until) = m.expires {
            expires = Some(expires.map_or(until, |e| e.min(until)));
        }
        let token = new_token();
        let (id, replaced) = self.db.write(|tx| {
            let replaced = tx.execute(
                "DELETE FROM tokens WHERE parent = ?1 AND host = ?2",
                params![m.id, host],
            )?;
            tx.execute(
                "INSERT INTO tokens (user, name, hash, kind, parent, host, repos, role, expires,
                                     created)
                 VALUES (?1, ?2, ?3, 'host', ?4, ?2, ?5, 'read', ?6, ?7)",
                params![
                    m.user.id,
                    host,
                    sha(&token),
                    m.id,
                    serde_json::to_string(&m.repos).expect("list"),
                    expires,
                    t
                ],
            )?;
            Ok::<_, rusqlite::Error>((tx.last_insert_rowid(), replaced > 0))
        })?;
        let info = self
            .token_info(id)?
            .ok_or_else(|| Error::Invalid("token vanished".into()))?;
        Ok((token, info, replaced))
    }

    /// The kind of token `id` (a row of `tokens`), if there is one.
    pub fn token_kind(&self, id: i64) -> Result<Option<String>> {
        Ok(self.db.read(|c| {
            c.query_row("SELECT kind FROM tokens WHERE id = ?1", [id], |r| r.get(0))
                .optional()
        })?)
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

    /// A master token makes a host token that reads what it names and
    /// lasts no longer; the same host again replaces it; the master
    /// reads nothing itself; deleting it deletes its hosts' tokens.
    #[test]
    fn host_tokens_follow_their_master() {
        let (_d, a) = auth();
        let repos = vec!["hello".to_string()];
        let in_a_day = now() + 86400;
        let (fleet, info) = a
            .create_token(
                "dev",
                "fleet",
                &repos,
                Role::Read,
                Some(in_a_day),
                TokenKind::Master,
            )
            .unwrap();
        assert_eq!(info.kind, "master");
        assert!(a.token(&fleet).is_none(), "a master token reads nothing");
        let m = a.master(&fleet, "192.0.2.7").unwrap();
        assert_eq!(m.repos, repos);
        let (web1, h, replaced) = a.host_token(&m, "Web1.example.org", Some(30)).unwrap();
        assert!(!replaced);
        assert_eq!(h.host.as_deref(), Some("web1.example.org"));
        assert_eq!(
            (h.kind.as_str(), h.role, h.expires),
            ("host", Role::Read, Some(in_a_day))
        );
        let c = a.token(&web1).unwrap();
        let s = c.scope.unwrap();
        assert_eq!(
            (s.repos, s.role, s.destroy),
            (repos.clone(), Role::Read, false)
        );
        assert!(a.master(&web1, "").is_none(), "a host token is no master");
        let listed = a.tokens(Some("dev")).unwrap();
        assert_eq!(listed.len(), 1, "{listed:?}");
        let hosts = listed[0].hosts.as_ref().unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(listed[0].used_addr.as_deref(), Some("192.0.2.7"));
        let (again, _, replaced) = a.host_token(&m, "web1.example.org", None).unwrap();
        assert!(replaced);
        assert!(a.token(&web1).is_none(), "replaced");
        assert!(a.token(&again).is_some());
        assert!(a.host_token(&m, "-bad", None).is_err());
        assert!(a.host_token(&m, "a b", None).is_err());
        a.delete_token(m.id, Some("dev")).unwrap();
        assert!(a.token(&again).is_none(), "gone with its master");
        assert!(a.master(&fleet, "").is_none());
    }

    /// Only a token made by token create or pkgpod login may destroy;
    /// a master token reads at most.
    #[test]
    fn host_destroy_is_for_user_and_login_tokens() {
        let (_d, a) = auth();
        let (t, info) = a
            .create_token_with("dev", "d", &[], Role::Write, None, TokenKind::Login, true)
            .unwrap();
        assert!(info.destroy);
        assert!(a.token(&t).unwrap().scope.unwrap().destroy);
        let (_, info) = a
            .create_token("dev", "plain", &[], Role::Write, None, TokenKind::User)
            .unwrap();
        assert!(!info.destroy);
        for (kind, role) in [
            (TokenKind::Master, Role::Read),
            (TokenKind::Trust { rule: 1 }, Role::Read),
        ] {
            assert!(
                a.create_token_with("dev", "x", &[], role, None, kind, true)
                    .is_err(),
                "{kind:?}"
            );
        }
        let master = a.create_token("dev", "m", &[], Role::Write, None, TokenKind::Master);
        assert!(master.is_err(), "a master reads at most");
    }
}
