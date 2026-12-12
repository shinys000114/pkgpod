// SPDX-License-Identifier: AGPL-3.0-only

//! Who can reach what, for those who look after it: the access review
//! (`GET /api/v1/access-review`: grants, team members, tokens, trust
//! rules and hooks, each with its last use, flagged where it looks
//! forgotten), a user's offboarding (`/api/v1/users/{user}/offboard`:
//! the plan, then applied), and what `token_idle_days` would revoke
//! (`GET /api/v1/settings/token-idle-preview`).

use std::collections::{BTreeSet, HashMap};

use axum::Json;
use axum::extract::{Path, Query, State};
use pkgpod_engine::RepoInfo;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::auth::{Caller, Role};
use crate::{App, Error, Result};

/// Days without use past which the review flags a grant, a member, a
/// token or a trust rule.
pub const UNUSED_DAYS: i64 = 90;

/// A line of the access review.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Item {
    /// grant, admin (a server admin), member, token, trust or hook.
    pub kind: &'static str,
    /// Who or what: `user:dev`, `team:devs`, a team member's name, a
    /// token as `user/name`, a trust rule's or a hook's name.
    pub subject: String,
    /// The repository it is of, `*` for every one; none for what is
    /// of no repository (a team member, a server admin).
    pub repo: Option<String>,
    /// Its role, where it has one.
    pub role: Option<String>,
    /// More of it, in words.
    pub detail: String,
    pub last_used: Option<i64>,
    /// never_used, unused_90_days, no_expiry, no_two_step.
    pub flags: Vec<&'static str>,
    /// A token's id and kind (user, login, master, repo), for the
    /// console's Delete and its host tokens; not in the API's answer.
    #[serde(skip)]
    pub token: Option<(i64, String)>,
}

/// What the review is of: every repository (a server admin's), or
/// these (their admin's), whose other repositories it does not name.
enum Of<'a> {
    All,
    Repos(&'a [RepoInfo]),
}

/// The last use of user `id`: a token's, a session's, an identity's.
fn user_last(c: &Connection, id: i64) -> rusqlite::Result<Option<i64>> {
    c.query_row(
        "SELECT max(x) FROM (
           SELECT max(used) AS x FROM tokens WHERE user = ?1
           UNION ALL SELECT max(coalesce(used, created)) FROM sessions WHERE user = ?1
           UNION ALL SELECT max(used) FROM identities WHERE user = ?1)",
        [id],
        |r| r.get(0),
    )
}

/// The flags of what was last used at `last`, at `now`.
fn use_flags(last: Option<i64>, now: i64) -> Vec<&'static str> {
    match last {
        None => vec!["never_used"],
        Some(t) if t < now - UNUSED_DAYS * 86400 => vec!["unused_90_days"],
        Some(_) => vec![],
    }
}

/// Whether token or rule entries `entries` (`repo`, `repo:prefix/`; none:
/// every one) reach repository `repo`.
fn reaches(entries: &[String], repo: &str) -> bool {
    entries.is_empty()
        || entries
            .iter()
            .any(|e| e == repo || e.strip_prefix(repo).is_some_and(|p| p.starts_with(':')))
}

/// `entries` as a reviewer of `of` is shown them: whole to a server
/// admin; else whether they name the repository or every one.
fn entries_shown(entries: &[String], of: &Of, repo: &str) -> String {
    match of {
        Of::All if entries.is_empty() => "every repository".into(),
        Of::All => entries.join(", "),
        Of::Repos(_) if entries.is_empty() => "every repository".into(),
        Of::Repos(_) => format!("{repo} (and maybe others)"),
    }
}

fn list(v: &str) -> Vec<String> {
    serde_json::from_str(v).unwrap_or_default()
}

/// The review of `of` at `now`; the address each token was last used
/// from only to a server admin (`addrs`), as People shows it (lane y,
/// P10d).
fn review(app: &App, of: Of, addrs: bool, now: i64) -> Result<Vec<Item>> {
    let mut out = Vec::new();
    let repos: Vec<(Option<i64>, String)> = match &of {
        Of::All => vec![(None, "*".into())],
        Of::Repos(rs) => rs.iter().map(|r| (Some(r.id), r.name.clone())).collect(),
    };
    let two_step = |id: i64| app.auth.two_step_on(id).unwrap_or(false);
    let hooks_named: HashMap<String, Vec<String>> = match &of {
        Of::All => HashMap::new(),
        Of::Repos(rs) => rs
            .iter()
            .map(|r| {
                let mut h = r.setting_list("hooks_before");
                h.extend(r.setting_list("hooks_after"));
                (r.name.clone(), h)
            })
            .collect(),
    };
    app.db.read(|c| {
        // Server admins, of everything: the full review only.
        if matches!(of, Of::All) {
            let mut st =
                c.prepare("SELECT id, name FROM users WHERE admin AND NOT disabled ORDER BY name")?;
            let admins: Vec<(i64, String)> = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (id, name) in admins {
                let last = user_last(c, id)?;
                let mut flags = use_flags(last, now);
                if !two_step(id) {
                    flags.push("no_two_step");
                }
                out.push(Item {
                    kind: "admin",
                    subject: format!("user:{name}"),
                    repo: None,
                    role: Some("admin".into()),
                    detail: "a server admin".into(),
                    last_used: last,
                    flags,
                    token: None,
                });
            }
        }
        for (rid, rname) in &repos {
            // Grants: of the repository and of every one (all of them
            // in the full review).
            let mut st = c.prepare(
                "SELECT ifnull(r.name, '*'), g.user, u.name, g.team, t.name, g.role
                 FROM grants g LEFT JOIN repos r ON r.id = g.repo
                   LEFT JOIN users u ON u.id = g.user LEFT JOIN teams t ON t.id = g.team
                 WHERE ?1 IS NULL OR g.repo = ?1 OR g.repo IS NULL
                 ORDER BY 1, 3, 5",
            )?;
            type G = (
                String,
                Option<i64>,
                Option<String>,
                Option<i64>,
                Option<String>,
                String,
            );
            let grants: Vec<G> = st
                .query_map([rid], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            let mut teams: Vec<(i64, String, String)> = Vec::new();
            for (repo, uid, uname, tid, tname, role) in grants {
                let (subject, last, mut flags) = match (uid, uname, tid, tname) {
                    (Some(id), Some(n), _, _) => {
                        let last = user_last(c, id)?;
                        let mut f = use_flags(last, now);
                        if role == "admin" && !two_step(id) {
                            f.push("no_two_step");
                        }
                        (format!("user:{n}"), last, f)
                    }
                    (_, _, Some(id), Some(n)) => {
                        teams.push((id, n.clone(), role.clone()));
                        let last: Option<i64> = {
                            let mut st =
                                c.prepare_cached("SELECT user FROM team_members WHERE team = ?1")?;
                            let ids: Vec<i64> = st
                                .query_map([id], |r| r.get(0))?
                                .collect::<rusqlite::Result<_>>()?;
                            let mut last = None;
                            for u in ids {
                                last = last.max(user_last(c, u)?);
                            }
                            last
                        };
                        (format!("team:{n}"), last, use_flags(last, now))
                    }
                    _ => continue,
                };
                flags.dedup();
                out.push(Item {
                    kind: "grant",
                    subject,
                    repo: Some(repo),
                    role: Some(role),
                    detail: String::new(),
                    last_used: last,
                    flags,
                    token: None,
                });
            }
            // The members of the teams granted.
            let mut seen = BTreeSet::new();
            for (tid, tname, trole) in &teams {
                if !seen.insert(*tid) {
                    continue;
                }
                let mut st = c.prepare_cached(
                    "SELECT u.id, u.name, m.role, i.name FROM team_members m
                       JOIN users u ON u.id = m.user LEFT JOIN idps i ON i.id = m.source
                     WHERE m.team = ?1 ORDER BY u.name",
                )?;
                let members: Vec<(i64, String, String, Option<String>)> = st
                    .query_map([tid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                for (uid, uname, mrole, source) in members {
                    let last = user_last(c, uid)?;
                    let mut flags = use_flags(last, now);
                    if trole == "admin" && !two_step(uid) {
                        flags.push("no_two_step");
                    }
                    out.push(Item {
                        kind: "member",
                        subject: uname,
                        repo: rid.is_some().then(|| rname.clone()),
                        role: Some(trole.clone()),
                        detail: match source {
                            Some(s) => {
                                format!("of team {tname} ({mrole}), by sign-in integration {s}")
                            }
                            None => format!("of team {tname} ({mrole})"),
                        },
                        last_used: last,
                        flags,
                        token: None,
                    });
                }
            }
            // Tokens (a trust rule's last minutes: its rule is reviewed).
            let mut st = c.prepare(
                "SELECT t.id, u.id, u.name, coalesce(t.host, t.name), t.kind, t.repos, t.role,
                        t.expires, max(coalesce(t.used, 0),
                          coalesce((SELECT max(h.used) FROM tokens h WHERE h.parent = t.id), 0)),
                        t.used_addr, t.parent
                 FROM tokens t LEFT JOIN users u ON u.id = t.user
                 WHERE t.kind != 'trust' ORDER BY u.name, t.name, t.id",
            )?;
            type T = (
                i64,
                Option<i64>,
                Option<String>,
                String,
                String,
                String,
                String,
                Option<i64>,
                i64,
                Option<String>,
                Option<i64>,
            );
            let tokens: Vec<T> = st
                .query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                        r.get(10)?,
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            for (id, uid, uname, name, kind, entries, role, expires, used, addr, parent) in tokens {
                let entries = list(&entries);
                if rid.is_some() {
                    // Of the repository: a token naming it, of a user
                    // who reaches it (a repository's token: its own).
                    if !reaches(&entries, rname) || (entries.is_empty() && uid.is_none()) {
                        continue;
                    }
                    if let Some(u) = uid
                        && !user_reaches(c, u, *rid)?
                    {
                        continue;
                    }
                }
                // A host token stands with its master, which counts
                // its uses.
                if parent.is_some() {
                    continue;
                }
                let last = (used > 0).then_some(used);
                let mut flags = use_flags(last, now);
                if expires.is_none() {
                    flags.push("no_expiry");
                }
                let mut detail = format!("{kind}, for {}", entries_shown(&entries, &of, rname));
                if let Some(a) = addr.filter(|_| addrs) {
                    detail.push_str(&format!(", last from {a}"));
                }
                if let Some(e) = expires {
                    detail.push_str(&format!(", ends {}", day(e)));
                }
                let subject = match uname {
                    Some(u) => format!("{u}/{name}"),
                    None => format!("repository token {name} of {}", entries.join(", ")),
                };
                out.push(Item {
                    kind: "token",
                    subject,
                    repo: Some(rname.clone()),
                    role: Some(role),
                    detail,
                    last_used: last,
                    flags,
                    token: Some((id, kind.clone())),
                });
            }
            // Trust rules.
            let mut st = c.prepare(
                "SELECT r.name, u.id, u.name, r.repos, r.write, r.used
                 FROM trust_rules r LEFT JOIN users u ON u.id = r.user ORDER BY r.name",
            )?;
            type R = (
                String,
                Option<i64>,
                Option<String>,
                String,
                bool,
                Option<i64>,
            );
            let rules: Vec<R> = st
                .query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            for (name, uid, uname, entries, write, used) in rules {
                let entries = list(&entries);
                if rid.is_some() {
                    let named = reaches(&entries, rname) && !(entries.is_empty() && uid.is_none());
                    let of_user = match uid {
                        Some(u) => user_reaches(c, u, *rid)?,
                        None => true,
                    };
                    if !named || !of_user {
                        continue;
                    }
                }
                out.push(Item {
                    kind: "trust",
                    subject: name,
                    repo: Some(rname.clone()),
                    role: Some(if write { "write" } else { "read" }.into()),
                    detail: match uname {
                        Some(u) => {
                            format!("acts as {u}, for {}", entries_shown(&entries, &of, rname))
                        }
                        None => format!("a publisher, for {}", entries_shown(&entries, &of, rname)),
                    },
                    last_used: used,
                    flags: use_flags(used, now),
                    token: None,
                });
            }
            // Webhooks of the repository (or every one), and the hooks
            // it names.
            let mut st = c.prepare(
                "SELECT w.name, w.repos, w.events,
                        (SELECT max(created) FROM webhook_deliveries d WHERE d.hook = w.id)
                 FROM webhooks w ORDER BY w.name",
            )?;
            let hooks: Vec<(String, String, String, Option<i64>)> = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (name, entries, events, last) in hooks {
                let entries = list(&entries);
                if rid.is_some() && !(entries.is_empty() || entries.contains(rname)) {
                    continue;
                }
                out.push(Item {
                    kind: "hook",
                    subject: name,
                    repo: Some(rname.clone()),
                    role: None,
                    detail: format!(
                        "a webhook of {}, events {}",
                        entries_shown(&entries, &of, rname),
                        list(&events).join(", ")
                    ),
                    last_used: last,
                    flags: vec![],
                    token: None,
                });
            }
            let mut st = c.prepare(
                "SELECT h.name, h.kind,
                        (SELECT max(created) FROM webhook_deliveries d WHERE d.server_hook = h.id)
                 FROM hooks h ORDER BY h.name",
            )?;
            let server_hooks: Vec<(String, String, Option<i64>)> = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (name, kind, last) in server_hooks {
                if rid.is_some() && !hooks_named.get(rname).is_some_and(|h| h.contains(&name)) {
                    continue;
                }
                out.push(Item {
                    kind: "hook",
                    subject: name,
                    repo: Some(rname.clone()),
                    role: None,
                    detail: format!("a {kind} hook"),
                    last_used: last,
                    flags: vec![],
                    token: None,
                });
            }
        }
        Ok::<_, rusqlite::Error>(())
    })?;
    Ok(out)
}

/// Whether user `user` reaches repository `repo` (its engine id): a
/// server admin, a grant of the user or of a team of theirs, on it or
/// on every one.
fn user_reaches(c: &Connection, user: i64, repo: Option<i64>) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT EXISTS (SELECT 1 FROM users WHERE id = ?1 AND admin)
             OR EXISTS (SELECT 1 FROM grants WHERE user = ?1 AND (repo = ?2 OR repo IS NULL))
             OR EXISTS (SELECT 1 FROM grants g JOIN team_members m ON m.team = g.team
                        WHERE m.user = ?1 AND (g.repo = ?2 OR g.repo IS NULL))",
        params![user, repo],
        |r| r.get(0),
    )
}

fn day(t: i64) -> String {
    jiff::Timestamp::from_second(t)
        .map(|t| t.strftime("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

#[derive(Deserialize)]
pub(crate) struct ReviewQ {
    #[serde(default)]
    repo: Option<String>,
}

/// The access review: of repository `repo` (its admins), or of every
/// one (server admins; a repository's admin gets those it administers,
/// each alone).
pub(crate) async fn access_review(
    State(app): St,
    Who(c): Who,
    Query(q): Query<ReviewQ>,
) -> Result<Json<Value>> {
    app.require_user(&c)?;
    blocking(&app, move |app| {
        let items = review_for(app, &c, q.repo.as_deref(), pkgpod_base::now())?;
        Ok(Json(json!({"repo": q.repo, "items": items})))
    })
    .await
}

/// The access review `c` is shown at `now`: of repository `repo` (its
/// admins), or of every one (server admins; a repository's admin gets
/// those it administers, each alone). Blocking. The API's answer and
/// the console's page alike.
pub(crate) fn review_for(app: &App, c: &Caller, repo: Option<&str>, now: i64) -> Result<Vec<Item>> {
    app.require_user(c)?;
    let addrs = c.is_admin();
    match repo.map(str::trim).filter(|r| !r.is_empty()) {
        Some(r) => {
            let r = app.repo_for(c, r, Role::Admin)?;
            review(app, Of::Repos(std::slice::from_ref(&r)), addrs, now)
        }
        None if c.is_admin() => review(app, Of::All, addrs, now),
        None => {
            let mine = administered(app, c)?;
            if mine.is_empty() {
                return Err(Error::Forbidden(
                    "an access review is of the repositories you administer: none".into(),
                ));
            }
            review(app, Of::Repos(&mine), addrs, now)
        }
    }
}

/// The repositories `c` administers, by name.
pub(crate) fn administered(app: &App, c: &Caller) -> Result<Vec<RepoInfo>> {
    Ok(app
        .engine
        .repos()?
        .into_iter()
        .filter(|r| app.repo_for(c, &r.name, Role::Admin).is_ok())
        .collect())
}

/// A user's offboarding, planned.
#[derive(Debug, Serialize)]
pub struct Offboard {
    pub user: String,
    /// It is disabled (false: it is already).
    pub disable: bool,
    /// Console sessions ended.
    pub sessions: i64,
    /// Its tokens, revoked: `name (kind)`.
    pub tokens: Vec<String>,
    /// Its linked accounts, `integration username`: kept while it is
    /// disabled, so that each stays its own and signs nobody in (no new
    /// user is made of one, where the integration lets new people in);
    /// unlinked when it is let back in ([`crate::auth::Auth::set_flags`]).
    pub identities: Vec<String>,
    /// Its team memberships a sign-in integration made, removed.
    pub teams: Vec<String>,
    /// Trust rules that act as it: left as they are (their tokens fail
    /// while it is disabled).
    pub trust_rules: Vec<String>,
    /// Repositories it is the only admin of: left as they are.
    pub only_admin_of: Vec<String>,
    /// Why it cannot be applied, if it cannot.
    pub refused: Option<String>,
}

/// The offboarding of user `name`.
pub(crate) fn offboard_plan(app: &App, name: &str) -> Result<Offboard> {
    let u = app.auth.user(name)?;
    let refused = if u.admin && !u.disabled {
        app.auth.keep_an_admin(&u).err().map(|e| e.told())
    } else {
        None
    };
    Ok(app.db.read(|c| {
        let strings = |q: &str| -> rusqlite::Result<Vec<String>> {
            let mut st = c.prepare(q)?;
            st.query_map([u.id], |r| r.get(0))?.collect()
        };
        let sessions: i64 = c.query_row(
            "SELECT count(*) FROM sessions WHERE user = ?1",
            [u.id],
            |r| r.get(0),
        )?;
        let only_admin_of = strings(
            "SELECT DISTINCT r.name FROM repos r
             WHERE (EXISTS (SELECT 1 FROM grants g WHERE (g.repo = r.id OR g.repo IS NULL)
                            AND g.user = ?1 AND g.role = 'admin')
                 OR EXISTS (SELECT 1 FROM grants g JOIN team_members m ON m.team = g.team
                            WHERE (g.repo = r.id OR g.repo IS NULL) AND m.user = ?1
                              AND g.role = 'admin'))
               AND NOT EXISTS (SELECT 1 FROM grants g JOIN users o ON o.id = g.user
                               WHERE (g.repo = r.id OR g.repo IS NULL) AND g.role = 'admin'
                                 AND o.id != ?1 AND NOT o.disabled)
               AND NOT EXISTS (SELECT 1 FROM grants g JOIN team_members m ON m.team = g.team
                                 JOIN users o ON o.id = m.user
                               WHERE (g.repo = r.id OR g.repo IS NULL) AND g.role = 'admin'
                                 AND o.id != ?1 AND NOT o.disabled)
             ORDER BY r.name",
        )?;
        Ok::<_, rusqlite::Error>(Offboard {
            user: u.name.clone(),
            disable: !u.disabled,
            sessions,
            tokens: strings(
                "SELECT coalesce(host, name) || ' (' || kind || ')' FROM tokens WHERE user = ?1
                 ORDER BY kind, name",
            )?,
            identities: strings(
                "SELECT i.name || ' ' || coalesce(x.username, x.subject) FROM identities x
                   JOIN idps i ON i.id = x.idp WHERE x.user = ?1 ORDER BY i.name",
            )?,
            teams: strings(
                "SELECT t.name FROM team_members m JOIN teams t ON t.id = m.team
                 WHERE m.user = ?1 AND m.source IS NOT NULL ORDER BY t.name",
            )?,
            trust_rules: strings("SELECT name FROM trust_rules WHERE user = ?1 ORDER BY name")?,
            only_admin_of,
            refused,
        })
    })?)
}

/// What offboarding `plan` does, in words.
fn offboard_words(p: &Offboard) -> String {
    let mut out = vec![if p.disable {
        format!("disable {}", p.user)
    } else {
        format!("{} is disabled already", p.user)
    }];
    out.push(format!("end {} console session(s)", p.sessions));
    out.push(format!("revoke {} token(s)", p.tokens.len()));
    if !p.identities.is_empty() {
        out.push(format!(
            "keep {} linked account(s) until let back in, then unlink them",
            p.identities.len()
        ));
    }
    out.push(format!(
        "take it out of {} team(s) a sign-in integration put it in",
        p.teams.len()
    ));
    out.join(", ")
}

/// A user's offboarding planned (server admins).
pub(crate) async fn offboard_get(
    State(app): St,
    Who(c): Who,
    Path(user): Path<String>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        let p = offboard_plan(app, &user)?;
        let mut v = json!(p);
        v["summary"] = json!(offboard_words(&p));
        v["applied"] = json!(false);
        Ok(Json(v))
    })
    .await
}

/// A user's offboarding applied (server admins), in one change; audited.
/// The last server admin is not disabled.
pub(crate) async fn offboard_post(
    State(app): St,
    Who(c): Who,
    Path(user): Path<String>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let actor = c.name().to_string();
    blocking(&app, move |app| {
        let p = offboard_plan(app, &user)?;
        if let Some(why) = &p.refused {
            return Err(Error::Invalid(why.clone()));
        }
        let u = app.auth.user(&user)?;
        app.db.write(|tx| {
            tx.execute("UPDATE users SET disabled = 1 WHERE id = ?1", [u.id])?;
            tx.execute("DELETE FROM sessions WHERE user = ?1", [u.id])?;
            tx.execute("DELETE FROM tokens WHERE user = ?1", [u.id])?;
            // Lane y (P10d): what would pay out after "Let back in": a
            // device code approved and not yet taken, a link begun.
            tx.execute("DELETE FROM device_codes WHERE user = ?1", [u.id])?;
            tx.execute("DELETE FROM login_flows WHERE user = ?1", [u.id])?;
            tx.execute(
                "DELETE FROM team_members WHERE user = ?1 AND source IS NOT NULL",
                [u.id],
            )?;
            Ok::<_, rusqlite::Error>(())
        })?;
        let words = offboard_words(&p);
        let mut detail = words.clone();
        if !p.trust_rules.is_empty() {
            detail.push_str(&format!(
                "; trust rules acting as it kept: {}",
                p.trust_rules.join(", ")
            ));
        }
        if !p.only_admin_of.is_empty() {
            detail.push_str(&format!("; only admin of: {}", p.only_admin_of.join(", ")));
        }
        app.auth.audit(&actor, "user offboard", &u.name, &detail);
        let mut v = json!(p);
        v["summary"] = json!(words);
        v["applied"] = json!(true);
        Ok(Json(v))
    })
    .await
}

#[derive(Deserialize)]
pub(crate) struct IdleQ {
    days: i64,
}

/// What `token_idle_days` at `days` would revoke now (server admins):
/// the tokens the daily cleanup would, by the same reading.
pub(crate) async fn token_idle_preview(
    State(app): St,
    Who(c): Who,
    Query(q): Query<IdleQ>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    if !(1..=3650).contains(&q.days) {
        return Err(Error::field("days", "days: 1 to 3650"));
    }
    blocking(&app, move |app| {
        let list = crate::ops::token_care::idle(app, q.days, pkgpod_base::now())?;
        Ok(Json(json!({"days": q.days, "tokens": list})))
    })
    .await
}
