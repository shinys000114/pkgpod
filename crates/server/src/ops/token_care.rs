// SPDX-License-Identifier: AGPL-3.0-only

//! Tokens' care: which end soon (the console's attention, the
//! `Pkgpod-Token-Ends` header the CLI warns of, webhook event `token`
//! 14, 7 and 1 days before), and which go unused (`token_idle_days`:
//! revoked by the daily cleanup, [`daily`]). Of people's tokens only: a
//! trust rule's lasts minutes, a repository's is no one's, and a host's
//! ends with its master, which stands for it.

use std::collections::{HashMap, HashSet};

use rusqlite::params;
use serde::Serialize;
use serde_json::{Value, json};

use crate::ops::settings::TOKEN_IDLE_DAYS;
use crate::{App, Result};

/// Days before its end a token is told of in the console and by the
/// CLI.
pub const SOON_DAYS: i64 = 7;

/// Days before its end webhook event `token` tells of a token, each
/// once.
pub const NOTICES: [i64; 3] = [1, 7, 14];

/// The `state` row of the notices told: each token's id, the fewest
/// days it was told of.
pub const TOLD: &str = "webhooks.token";

/// Who the daily revokes are by.
const ACTOR: &str = "pkgpod";

/// User `user`'s tokens (made by token create, pkgpod login, master)
/// that end after `now` and by `until`: their names, kinds and ends,
/// soonest first. One indexed read: the console's attention asks on
/// every page.
pub fn ending(app: &App, user: &str, now: i64, until: i64) -> Vec<(String, String, i64)> {
    app.db
        .read(|c| {
            let mut st = c.prepare_cached(
                "SELECT t.name, t.kind, t.expires FROM tokens t JOIN users u ON u.id = t.user
                 WHERE u.name = ?1 AND t.kind IN ('user', 'login', 'master')
                   AND t.expires > ?2 AND t.expires <= ?3
                 ORDER BY t.expires, t.name",
            )?;
            st.query_map(params![user, now, until], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })
        .unwrap_or_default()
}

/// When a token made at `made` that `expires` ends, for the CLI to warn
/// of: its end, if it comes within [`SOON_DAYS`] of `now` and the token
/// was made to last longer than that (one made for a day, as `pkgpod
/// login --destroy` makes, is not warned of on every command). Lane s
/// (P10c): of what the request's token lookup read
/// ([`crate::auth::Scope::made`]), with no read of its own.
pub fn ends_soon(made: i64, expires: Option<i64>, now: i64) -> Option<i64> {
    let soon = SOON_DAYS * 86400;
    expires.filter(|e| *e > now && *e - now <= soon && *e - made > soon)
}

/// A token unused for a while, as `token_idle_days` revokes it.
#[derive(Debug, Clone, Serialize)]
pub struct Idle {
    pub id: i64,
    pub user: String,
    /// Its name (a host token's: its host).
    pub name: String,
    pub kind: String,
    pub created: i64,
    pub used: Option<i64>,
    pub used_addr: Option<String>,
    /// Its last use, or when it was made if never used; a master's
    /// counts its hosts' too.
    pub last: i64,
    pub expires: Option<i64>,
}

/// The tokens unused for `days` days or more at `now` (never used:
/// since made): of users (token create, pkgpod login), masters (with
/// their hosts' uses) and hosts (one whose master goes too is left to
/// it). What the daily cleanup revokes with `token_idle_days` at
/// `days`, and its preview lists. Trust rules' and repositories'
/// tokens are not of them.
pub fn idle(app: &App, days: i64, now: i64) -> Result<Vec<Idle>> {
    let cutoff = now - days * 86400;
    let rows: Vec<(Idle, Option<i64>)> = app.db.read(|c| {
        let mut st = c.prepare(
            "SELECT t.id, u.name, coalesce(t.host, t.name), t.kind, t.created, t.used,
                    t.used_addr, t.expires, t.parent,
                    max(coalesce(t.used, t.created),
                        coalesce((SELECT max(coalesce(h.used, h.created)) FROM tokens h
                                  WHERE h.parent = t.id), 0)) AS last
             FROM tokens t JOIN users u ON u.id = t.user
             WHERE t.kind IN ('user', 'login', 'master', 'host') AND last <= ?1
             ORDER BY u.name, t.name, t.id",
        )?;
        st.query_map([cutoff], |r| {
            Ok((
                Idle {
                    id: r.get(0)?,
                    user: r.get(1)?,
                    name: r.get(2)?,
                    kind: r.get(3)?,
                    created: r.get(4)?,
                    used: r.get(5)?,
                    used_addr: r.get(6)?,
                    expires: r.get(7)?,
                    last: r.get(9)?,
                },
                r.get(8)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
    })?;
    let masters: HashSet<i64> = rows
        .iter()
        .filter(|(t, _)| t.kind == "master")
        .map(|(t, _)| t.id)
        .collect();
    Ok(rows
        .into_iter()
        .filter(|(_, parent)| !parent.is_some_and(|p| masters.contains(&p)))
        .map(|(t, _)| t)
        .collect())
}

/// Revokes the tokens [`idle`] lists for `days` at `now`, each still
/// unused as the delete runs (one used since is kept); audited each,
/// by pkgpod. Those revoked.
pub fn revoke_idle(app: &App, days: i64, now: i64) -> Result<Vec<Idle>> {
    let cutoff = now - days * 86400;
    let list = idle(app, days, now)?;
    let gone = app.db.write(|tx| {
        let mut gone = Vec::new();
        for t in list {
            let n = tx.execute(
                "DELETE FROM tokens WHERE id = ?1 AND coalesce(used, created) <= ?2
                   AND NOT EXISTS (SELECT 1 FROM tokens h WHERE h.parent = tokens.id
                                   AND coalesce(h.used, h.created) > ?2)",
                params![t.id, cutoff],
            )?;
            if n > 0 {
                gone.push(t);
            }
        }
        Ok::<_, rusqlite::Error>(gone)
    })?;
    for t in &gone {
        let detail = format!(
            "{} ({}, unused for {} days: token_idle_days {days})",
            t.name,
            t.kind,
            (now - t.last) / 86400
        );
        app.auth.audit(ACTOR, "token revoke", &t.user, &detail);
    }
    Ok(gone)
}

/// Tells webhooks of every repository that take event `token` of each
/// token (of a user, a login, a master) ending within 14, 7 and 1 days
/// of `now`, once each: the days told are kept in [`TOLD`], and a mark
/// the token was made inside is not told (a token made for 3 days is
/// told 1 day before, not 7). How many notices it sent.
pub fn tell_ending(app: &App, now: i64) -> Result<usize> {
    let last = NOTICES[NOTICES.len() - 1] * 86400;
    let rows: Vec<(i64, String, String, String, i64, i64)> = app.db.read(|c| {
        let mut st = c.prepare(
            "SELECT t.id, u.name, t.name, t.kind, t.expires, t.created
             FROM tokens t JOIN users u ON u.id = t.user
             WHERE t.kind IN ('user', 'login', 'master') AND t.expires > ?1 AND t.expires <= ?2
             ORDER BY t.expires",
        )?;
        st.query_map(params![now, now + last], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
    })?;
    let mut told: HashMap<String, i64> = crate::auth::keys::get_state(&app.db, TOLD)?
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default();
    // A token ended or gone is told of no more.
    let here: HashSet<String> = rows.iter().map(|r| r.0.to_string()).collect();
    told.retain(|id, _| here.contains(id));
    let mut sent = 0;
    for (id, user, name, kind, expires, created) in rows {
        let Some(mark) = NOTICES
            .iter()
            .copied()
            .find(|d| expires - now <= d * 86400 && expires - created > d * 86400)
        else {
            continue;
        };
        let key = id.to_string();
        if told.get(&key).is_some_and(|t| *t <= mark) {
            continue;
        }
        let days = (expires - now + 86399) / 86400;
        let payload = json!({"event": "token", "id": id, "user": user, "name": name,
            "kind": kind, "expires": expires, "days": days, "time": now});
        crate::ops::webhooks::token_event(app, &payload)?;
        told.insert(key, mark);
        sent += 1;
    }
    let kept = serde_json::to_string(&told).expect("json");
    app.db
        .write(|tx| crate::auth::keys::set_state_in(tx, TOLD, Some(&kept)))?;
    Ok(sent)
}

/// The daily cleanup's step of tokens at `now`: ending ones told to
/// webhooks ([`tell_ending`]), unused ones revoked where
/// `token_idle_days` is set ([`revoke_idle`]), each named in its row and
/// the server's log.
pub fn daily(app: &App, now: i64) -> Value {
    let row =
        |state: &str, detail: String| json!({"repo": "(tokens)", "state": state, "detail": detail});
    let told = match tell_ending(app, now) {
        Ok(n) => n,
        Err(e) => {
            tracing::error!("tokens ending: {e}");
            return row("failed", e.to_string());
        }
    };
    let days = TOKEN_IDLE_DAYS.count(&app.db);
    let gone = if days > 0 {
        match revoke_idle(app, days, now) {
            Ok(g) => g,
            Err(e) => {
                tracing::error!("tokens unused: {e}");
                return row("failed", e.to_string());
            }
        }
    } else {
        Vec::new()
    };
    let named: Vec<String> = gone
        .iter()
        .map(|t| match t.used {
            Some(_) => format!("{}/{} ({})", t.user, t.name, t.kind),
            None => format!("{}/{} ({}, never used)", t.user, t.name, t.kind),
        })
        .collect();
    let revoked = match (days, named.is_empty()) {
        (0, _) => "token_idle_days is 0: none revoked unused".to_string(),
        (d, true) => format!("none unused for {d} days"),
        (d, false) => {
            let line = format!(
                "revoked {} unused for {d} days: {}",
                named.len(),
                named.join(", ")
            );
            tracing::info!("tokens: {line}");
            line
        }
    };
    let detail = format!("{revoked}; {told} told to webhooks as ending");
    row(
        if named.is_empty() && told == 0 {
            "nothing"
        } else {
            "applied"
        },
        detail,
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::auth::{Role, TokenKind};

    fn app() -> (tempfile::TempDir, Arc<App>) {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        (d, app)
    }

    /// Lane s (P10c): a token's end is told from what its lookup read:
    /// within 7 days of it, of one made to last longer, not of one made
    /// for a day, nor of a token past its end or ending later.
    #[test]
    fn a_tokens_end_is_told_from_its_lookup() {
        let (_d, app) = app();
        app.auth
            .create_user("dev", "dev-password-1", false)
            .unwrap();
        let now = pkgpod_base::now();
        let day = 86400;
        let (token, info) = app
            .auth
            .create_token(
                "dev",
                "ci",
                &[],
                Role::Read,
                Some(now + 3 * day),
                TokenKind::User,
            )
            .unwrap();
        app.db
            .write(|tx| {
                tx.execute(
                    "UPDATE tokens SET created = ?1 WHERE id = ?2",
                    params![now - 27 * day, info.id],
                )
            })
            .unwrap();
        let s = app.auth.token(&token).unwrap().scope.unwrap();
        assert_eq!(s.made, Some(now - 27 * day));
        assert_eq!(
            ends_soon(s.made.unwrap(), s.expires, now),
            Some(now + 3 * day)
        );
        // Made for a day; ending in 8 days; ended; never.
        assert_eq!(ends_soon(now, Some(now + day), now), None);
        assert_eq!(ends_soon(now - 30 * day, Some(now + 8 * day), now), None);
        assert_eq!(ends_soon(now - 30 * day, Some(now - 1), now), None);
        assert_eq!(ends_soon(now - 30 * day, None, now), None);
    }

    /// A token unused for the days set is revoked (never used: since
    /// made); one used since, a trust rule's and a host's whose master
    /// was used are kept; a master goes with its hosts when none of them
    /// was used.
    #[test]
    fn token_idle_revokes_the_unused_alone() {
        let (_d, app) = app();
        app.auth
            .create_user("dev", "dev-password-1", false)
            .unwrap();
        let now = pkgpod_base::now();
        let mk = |name: &str, kind: TokenKind| {
            app.auth
                .create_token("dev", name, &[], Role::Read, None, kind)
                .unwrap()
                .1
                .id
        };
        let (old, used, fresh, fleet) = (
            mk("old", TokenKind::User),
            mk("used", TokenKind::User),
            mk("fresh", TokenKind::Login),
            mk("fleet", TokenKind::Master),
        );
        let day = 86400;
        let set = |q: String| app.db.write(|tx| tx.execute_batch(&q)).unwrap();
        set(format!(
            "UPDATE tokens SET created = {} WHERE id IN ({old}, {used}, {fleet});
             UPDATE tokens SET used = {} WHERE id = {used};",
            now - 100 * day,
            now - 2 * day
        ));
        let names = |l: &[Idle]| l.iter().map(|t| t.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(&idle(&app, 30, now).unwrap()), ["fleet", "old"]);
        // A host used lately keeps its master.
        let user = app
            .auth
            .users()
            .unwrap()
            .into_iter()
            .find(|u| u.name == "dev");
        let m = crate::auth::hosts::Master {
            id: fleet,
            user: user.unwrap(),
            repos: Vec::new(),
            expires: None,
        };
        let (_, h, _) = app.auth.host_token(&m, "web1", None).unwrap();
        assert_eq!(names(&idle(&app, 30, now).unwrap()), ["old"]);
        set(format!(
            "UPDATE tokens SET created = {} WHERE id = {}",
            now - 50 * day,
            h.id
        ));
        assert_eq!(names(&idle(&app, 30, now).unwrap()), ["fleet", "old"]);
        let gone = revoke_idle(&app, 30, now).unwrap();
        assert_eq!(names(&gone), ["fleet", "old"]);
        let mut left: Vec<String> = app
            .auth
            .tokens(Some("dev"))
            .unwrap()
            .into_iter()
            .map(|t| t.name)
            .collect();
        left.sort();
        assert_eq!(left, ["fresh", "used"]);
        let _ = fresh;
    }

    /// Ending tokens are told 14, 7 and 1 days before, once each, not
    /// of a mark they were made inside.
    #[test]
    fn token_ending_told_once_at_each_mark() {
        let (_d, app) = app();
        app.auth
            .create_user("dev", "dev-password-1", false)
            .unwrap();
        let now = pkgpod_base::now();
        let day = 86400;
        let (_, t) = app
            .auth
            .create_token(
                "dev",
                "ci",
                &[],
                Role::Read,
                Some(now + 13 * day),
                TokenKind::User,
            )
            .unwrap();
        let (_, short) = app
            .auth
            .create_token(
                "dev",
                "brief",
                &[],
                Role::Read,
                Some(now + 3 * day),
                TokenKind::User,
            )
            .unwrap();
        app.db
            .write(|tx| {
                tx.execute(
                    "UPDATE tokens SET created = ?1 WHERE id = ?2",
                    params![now - 30 * day, t.id],
                )
            })
            .unwrap();
        assert_eq!(tell_ending(&app, now).unwrap(), 1, "ci at 14 days");
        assert_eq!(tell_ending(&app, now).unwrap(), 0, "once");
        assert_eq!(tell_ending(&app, now + 7 * day).unwrap(), 1, "ci at 7 days");
        // brief, made 3 days from its end, is told 1 day before only.
        assert_eq!(
            tell_ending(&app, now + 2 * day + 3600).unwrap(),
            1,
            "brief at 1 day"
        );
        assert_eq!(
            tell_ending(&app, now + 12 * day + 3600).unwrap(),
            1,
            "ci at 1 day"
        );
        let told = crate::auth::keys::get_state(&app.db, TOLD)
            .unwrap()
            .unwrap();
        assert!(!told.contains(&short.id.to_string()), "{told}");
    }
}
