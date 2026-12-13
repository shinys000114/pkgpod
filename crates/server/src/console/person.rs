// SPDX-License-Identifier: AGPL-3.0-only

//! Lane b (P10c): what People tells of how each person signs in (their
//! password, a directory's, linked accounts, a second step), where they
//! were last seen from, their tokens with a master's host tokens under
//! it; and what a server admin does of it in the person's drawer (turn
//! off their second step, unlink an account, log them out everywhere)
//! and on the Lock out page (the offboard plan, applied once).

use std::collections::HashMap;

use crate::api::access::{Offboard, offboard_plan};
use crate::auth::{TokenInfo, User};

use super::*;

/// How long unused before a person or a token is said to be idle (as
/// the access review flags it).
const IDLE_DAYS: i64 = crate::api::access::UNUSED_DAYS;

/// How a person can sign in, as the list says it.
#[derive(Debug, Default, Clone)]
pub struct Ways {
    pub password: bool,
    /// Directories (LDAP) and other integrations they are linked at.
    pub ldap: Vec<String>,
    pub sso: Vec<String>,
    pub app: bool,
    pub key: bool,
}

/// Every user's ways in, by name, in one read.
pub(crate) fn ways(app: &App) -> Result<HashMap<String, Ways>> {
    Ok(app.db.read(|c| {
        let mut st = c.prepare_cached(
            "SELECT u.name, u.password IS NOT NULL,
                    (SELECT group_concat(d.kind || char(9) || d.name, char(10))
                       FROM identities i JOIN idps d ON d.id = i.idp WHERE i.user = u.id),
                    EXISTS (SELECT 1 FROM user_totp t
                            WHERE t.user = u.id AND t.confirmed IS NOT NULL),
                    EXISTS (SELECT 1 FROM webauthn_keys k WHERE k.user = u.id)
             FROM users u",
        )?;
        let rows = st.query_map([], |r| {
            let linked: Option<String> = r.get(2)?;
            let mut w = Ways {
                password: r.get(1)?,
                app: r.get(3)?,
                key: r.get(4)?,
                ..Ways::default()
            };
            for l in linked.as_deref().unwrap_or_default().lines() {
                let (kind, name) = l.split_once('\t').unwrap_or(("", l));
                match kind {
                    "ldap" => w.ldap.push(name.to_string()),
                    _ => w.sso.push(name.to_string()),
                }
            }
            w.ldap.sort();
            w.sso.sort();
            Ok((r.get::<_, String>(0)?, w))
        })?;
        rows.collect::<rusqlite::Result<HashMap<_, _>>>()
    })?)
}

/// The server's `two_factor` setting (off, admins or everyone).
fn policy(app: &App) -> Option<String> {
    crate::auth::keys::get_setting(&app.db, crate::ops::settings::TWO_FACTOR.name)
        .ok()
        .flatten()
}

/// "Signs in with", in words: the ways (`Password`, `corp-ldap
/// password`, `github`), then the second step; whether they have no
/// password (an integration alone); the pill when this server asks a
/// second step of them and they have none.
pub(crate) fn signs_with(w: &Ways, covered: bool) -> (String, bool, &'static str) {
    let mut ways: Vec<String> = Vec::new();
    if w.password {
        ways.push("Password".into());
    }
    ways.extend(w.ldap.iter().map(|d| format!("{d} password")));
    let typed = !ways.is_empty();
    ways.extend(w.sso.iter().cloned());
    if ways.is_empty() {
        return ("No way in".into(), false, "");
    }
    let mut words = ways.join(" or ");
    if typed {
        match (w.app, w.key) {
            (true, true) => words.push_str(", then app or key"),
            (true, false) => words.push_str(", then app"),
            (false, true) => words.push_str(", then key"),
            _ => {}
        }
    }
    let pill = match typed && covered && !w.app && !w.key {
        true => "No second step",
        false => "",
    };
    (words, !typed, pill)
}

/// Whether the server's `two_factor` asks a second step of a user who
/// is (or is not) a server admin.
pub(crate) fn covers(policy: Option<&str>, admin: bool) -> bool {
    crate::auth::steps::policy_covers(policy, admin)
}

/// The two-factor policy, read once for a list.
pub(crate) fn two_factor(app: &App) -> Option<String> {
    policy(app)
}

/// When each user was last seen by a browser or a token of theirs, and
/// from where (the latest with an address), in one read.
pub(crate) fn last_seen(app: &App) -> Result<HashMap<String, (i64, Option<String>)>> {
    let rows: Vec<(String, i64, Option<String>)> = app.db.read(|c| {
        let mut st = c.prepare_cached(
            "SELECT u.name, x.at, x.addr FROM users u JOIN (
                 SELECT user, coalesce(used, created) AS at, addr FROM sessions
                 UNION ALL
                 SELECT user, used, used_addr FROM tokens
                  WHERE used IS NOT NULL AND user IS NOT NULL
             ) x ON x.user = u.id
             ORDER BY x.at",
        )?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect()
    })?;
    let mut out: HashMap<String, (i64, Option<String>)> = HashMap::new();
    for (name, at, addr) in rows {
        let e = out.entry(name).or_insert((at, None));
        e.0 = e.0.max(at);
        if addr.is_some() {
            e.1 = addr;
        }
    }
    Ok(out)
}

/// A person's "Last seen": when, from where, and the idle pill (words
/// alone when idle).
pub(crate) fn seen_words(
    login: Option<i64>,
    act: Option<&(i64, Option<String>)>,
    now: i64,
) -> (String, String, String) {
    let at = login.max(act.map(|a| a.0));
    let addr = act.and_then(|a| a.1.clone()).unwrap_or_default();
    match at {
        None => ("never".into(), String::new(), String::new()),
        Some(t) if now - t > IDLE_DAYS * 86400 => (
            String::new(),
            String::new(),
            format!("Unused {} days", (now - t) / 86400),
        ),
        Some(t) => (super::since(t, now), addr, String::new()),
    }
}

/// A token's "Last seen" (a master's: by its latest host), its address
/// or host, and its pills.
pub(crate) fn token_seen(t: &TokenInfo, now: i64) -> (String, String, Vec<&'static str>) {
    let mut pills = Vec::new();
    let latest = t
        .hosts
        .iter()
        .flatten()
        .filter(|h| h.used.is_some())
        .max_by_key(|h| h.used);
    let (used, sub) = match latest {
        Some(h) if h.used >= t.used => (
            h.used,
            match &h.used_addr {
                Some(a) => format!("by {}, {a}", h.host.as_deref().unwrap_or_default()),
                None => format!("by {}", h.host.as_deref().unwrap_or_default()),
            },
        ),
        _ => (t.used, t.used_addr.clone().unwrap_or_default()),
    };
    let words = match used {
        None => {
            pills.push("Never used");
            String::new()
        }
        Some(u) if now - u > IDLE_DAYS * 86400 => {
            pills.push("Unused 90+ days");
            super::since(u, now)
        }
        Some(u) => super::since(u, now),
    };
    if t.expires.is_none() && t.kind != "host" {
        pills.push("Never expires");
    }
    (words, sub, pills)
}

// ---- the drawer ----

/// A linked account in the drawer.
pub struct Linked {
    pub id: i64,
    /// `github bob-gh`.
    pub words: String,
    pub used: String,
    pub ldap: bool,
    /// Unlinking it leaves them no way in.
    pub only_way: bool,
    pub idp: String,
}

/// How a person signs in, as their drawer tells a server admin.
pub struct SigningIn {
    pub password: bool,
    /// The directory whose password they sign in with, if one.
    pub ldap: String,
    pub linked: Vec<Linked>,
    pub two_step_on: bool,
    pub two_step: String,
    pub browsers: i64,
}

pub(crate) fn signing_in(app: &App, u: &User, now: i64) -> Result<SigningIn> {
    let linked = crate::sso::accounts::of_user(app, u.id)?;
    let password: bool = app.db.read(|c| {
        c.query_row(
            "SELECT password IS NOT NULL FROM users WHERE id = ?1",
            [u.id],
            |r| r.get(0),
        )
    })?;
    let browsers: i64 = app.db.read(|c| {
        c.query_row(
            "SELECT count(*) FROM sessions WHERE user = ?1 AND expires > ?2",
            rusqlite::params![u.id, now],
            |r| r.get(0),
        )
    })?;
    let ldap = linked
        .iter()
        .find(|l| l.kind == "ldap")
        .map(|l| l.integration.clone())
        .unwrap_or_default();
    let ts = app.auth.two_step(u)?;
    let on = ts.app || !ts.keys.is_empty();
    let pol = policy(app);
    let two_step = if on {
        let mut v = Vec::new();
        if ts.app {
            v.push("authenticator app".to_string());
        }
        match ts.keys.len() {
            0 => {}
            1 => v.push("1 security key".into()),
            n => v.push(format!("{n} security keys")),
        }
        let codes = match ts.recovery_codes {
            1 => "1 recovery code left".to_string(),
            n => format!("{n} recovery codes left"),
        };
        format!("On: {}, {codes}.", v.join(", "))
    } else if !password && ldap.is_empty() && !linked.is_empty() {
        format!("Off. Not asked: {} asks its own.", linked[0].integration)
    } else if covers(pol.as_deref(), u.admin) {
        "Off. This server asks it of them: they set it up at their next sign-in.".into()
    } else if pol.as_deref() == Some("admins") {
        "Off. This server asks it of server admins; they are not one.".into()
    } else {
        "Off. This server does not ask it.".into()
    };
    let n = linked.len();
    let linked = linked
        .into_iter()
        .map(|l| Linked {
            id: l.id,
            words: format!(
                "{} {}",
                l.integration,
                l.username.as_deref().unwrap_or(&l.subject)
            ),
            used: l
                .used
                .map(|t| format!("used {}", super::since(t, now)))
                .unwrap_or_else(|| "not used yet".into()),
            ldap: l.kind == "ldap",
            only_way: !password && n == 1,
            idp: l.integration,
        })
        .collect();
    Ok(SigningIn {
        password,
        ldap,
        linked,
        two_step_on: on,
        two_step,
        browsers,
    })
}

/// A token in the person's drawer.
pub struct TokRow {
    pub id: i64,
    pub name: String,
    pub master: bool,
    pub host: bool,
    pub can: String,
    pub destroy: bool,
    pub sub: String,
    pub last: String,
    pub last_sub: String,
    pub pills: Vec<&'static str>,
    pub hosts: usize,
}

/// A master token with its host tokens, or a token alone.
pub struct TokGroup {
    pub rows: Vec<TokRow>,
}

impl TokGroup {
    /// Lane p (P10e): the master token whose delete takes host tokens
    /// with it, asked first in the confirm panel: its id (its rows'
    /// tbody is `tok-<id>`), else 0.
    pub fn asked(&self) -> i64 {
        match self.rows.first() {
            Some(t) if t.master && t.hosts > 0 => t.id,
            _ => 0,
        }
    }
}

fn tok_row(t: &TokenInfo, now: i64) -> TokRow {
    let (last, last_sub, pills) = token_seen(t, now);
    let reach = super::people::token_for_words(&t.repos);
    let can = match t.kind.as_str() {
        "master" => format!("Hands out tokens that read {reach}"),
        _ => format!("{} {reach}", can_verb(t.role)),
    };
    let ends = match t.expires {
        Some(e) if e <= now => "expired".to_string(),
        Some(e) => format!("expires in {} days", (e - now + 86399) / 86400),
        None => "never expires".into(),
    };
    TokRow {
        id: t.id,
        name: match t.kind.as_str() {
            "host" => t.host.clone().unwrap_or_else(|| t.name.clone()),
            _ => t.name.clone(),
        },
        master: t.kind == "master",
        host: t.kind == "host",
        can,
        destroy: t.destroy,
        sub: match t.kind.as_str() {
            "login" => format!("from pkgpod login, {ends}"),
            "host" => String::new(),
            _ => ends,
        },
        last,
        last_sub,
        pills: pills
            .into_iter()
            .filter(|p| *p != "Never expires")
            .collect(),
        hosts: t.hosts.as_ref().map_or(0, Vec::len),
    }
}

/// A role as the verb of a token's reach.
fn can_verb(r: Role) -> &'static str {
    match r {
        Role::Admin => "Manage",
        Role::Write => "Upload to",
        Role::Read => "Read",
    }
}

/// `user`'s tokens, each master followed by its host tokens.
pub(crate) fn token_groups(app: &App, user: &str, now: i64) -> Result<Vec<TokGroup>> {
    let mut out = Vec::new();
    for t in app.auth.tokens(Some(user))? {
        let mut rows = vec![tok_row(&t, now)];
        for h in t.hosts.iter().flatten() {
            rows.push(tok_row(h, now));
        }
        out.push(TokGroup { rows });
    }
    Ok(out)
}

/// The teams an integration's group rules put `user` in: team, the
/// integration.
pub(crate) fn rule_teams(app: &App, user: i64) -> Result<HashMap<String, String>> {
    Ok(app.db.read(|c| {
        let mut st = c.prepare_cached(
            "SELECT t.name, d.name FROM team_members m JOIN teams t ON t.id = m.team
               JOIN idps d ON d.id = m.source WHERE m.user = ?1",
        )?;
        st.query_map([user], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect()
    })?)
}

/// The person's drawer again, `toast` said: what a change from it
/// answers (the drawer stays open, as it is now).
pub(crate) async fn drawer_again(
    app: &Arc<App>,
    v: &Viewer,
    user: &str,
    toast: String,
) -> Response {
    let c = v.caller.clone();
    let me = v.s.user.clone();
    let subject = format!("user:{user}");
    let part = api::blocking(app, move |app| {
        super::people::rights_part_of(app, &c, &me, &subject)
    })
    .await;
    match part {
        Ok(p) => {
            let mut r = render(&p);
            let h = r.headers_mut();
            h.insert("HX-Retarget", HeaderValue::from_static("#who-body"));
            h.insert("HX-Reswap", HeaderValue::from_static("innerHTML"));
            super::plans::triggered(&mut r, json!({ "pkgpod-toast": toast }));
            r
        }
        Err(e) => err_part(e),
    }
}

/// A person's second step turned off (a server admin's): what was on,
/// said.
pub(crate) async fn two_step_off(State(app): St, v: Viewer, Path(user): Path<String>) -> Response {
    let r = api::two_step::user_two_step_reset(State(app.clone()), v.who(), Path(user.clone()));
    match r.await {
        Ok(Json(done)) => {
            let said = done["said"].as_str().unwrap_or_default();
            let toast = match said {
                "nothing was on" => format!("{user} had no two-step sign-in on."),
                s => format!("Turned off two-step sign-in for {user}: {s}."),
            };
            drawer_again(&app, &v, &user, toast).await
        }
        Err(e) => err_part(e),
    }
}

/// A person logged out of every browser (a server admin's).
pub(crate) async fn sessions_end(State(app): St, v: Viewer, Path(user): Path<String>) -> Response {
    let r = api::sessions::user_sessions_end(State(app.clone()), v.who(), Path(user.clone()));
    match r.await {
        Ok(Json(done)) => {
            let toast = match done["ended"].as_i64().unwrap_or(0) {
                0 => format!("{user} was signed in nowhere."),
                1 => format!("Logged {user} out of 1 browser."),
                n => format!("Logged {user} out of {n} browsers."),
            };
            drawer_again(&app, &v, &user, toast).await
        }
        Err(e) => err_part(e),
    }
}

/// A person's linked account unlinked (a server admin's): not refused
/// when it was their only way in (the drawer said so first).
pub(crate) async fn identity_unlink(
    State(app): St,
    v: Viewer,
    Path((user, id)): Path<(String, i64)>,
) -> Response {
    let r =
        api::signin::user_identity_delete(State(app.clone()), v.who(), Path((user.clone(), id)));
    match r.await {
        Ok(_) => {
            // Lane p (P10e): their last way in gone, said as Let back
            // in says it (the drawer said it first, as it does now).
            let name = user.clone();
            let none = api::blocking(&app, move |app| {
                let u = app.auth.user(&name)?;
                app.auth.no_way_in(u.id)
            })
            .await
            .unwrap_or(false);
            let toast = if none {
                format!(
                    "Unlinked an account of {user}: they have no way to sign in now. Give them a \
                     password, then they link their accounts again."
                )
            } else {
                format!("Unlinked an account of {user}.")
            };
            drawer_again(&app, &v, &user, toast).await
        }
        Err(e) => err_part(e),
    }
}

// ---- Lock out: the offboard plan ----

#[derive(Template)]
#[template(path = "people_offboard.html")]
pub(crate) struct OffboardPage {
    pub(crate) s: Shell,
    pub(crate) plan: Offboard,
    /// The tokens it deletes, in words, and how many (host tokens too).
    pub(crate) tokens: Vec<String>,
    pub(crate) teams_kept: Vec<String>,
}

/// What a token is, in the plan's words: "ci (uploads to acme)".
fn token_words(t: &TokenInfo) -> String {
    let reach = super::people::token_for_words(&t.repos);
    let what = match (t.kind.as_str(), t.role) {
        ("login", _) => "from pkgpod login".to_string(),
        ("master", _) => {
            let hosts: Vec<String> = t
                .hosts
                .iter()
                .flatten()
                .filter_map(|h| h.host.clone())
                .collect();
            match hosts.len() {
                0 => "a master token".to_string(),
                1 => format!("a master token, and its host token {}", hosts[0]),
                n => format!(
                    "a master token, and its {n} host tokens {}",
                    and_words(&hosts)
                ),
            }
        }
        (_, _) if t.destroy => "may delete for good".to_string(),
        (_, Role::Admin) => format!("manages {reach}"),
        (_, Role::Write) => format!("uploads to {reach}"),
        (_, Role::Read) => format!("reads {reach}"),
    };
    format!("{} ({what})", t.name)
}

/// The Lock out page: what locking `user` out does, and what it leaves
/// as it is (server admins).
pub(crate) async fn offboard_page(st: St, v: Viewer, Path(user): Path<String>) -> Response {
    let s = v.shell("people").await;
    page(s.clone(), offboard_page_of(st, v, s, user).await)
}

async fn offboard_page_of(State(app): St, v: Viewer, s: Shell, user: String) -> Result<Response> {
    app.require_admin(&v.caller)?;
    let (plan, tokens, teams_kept) = api::blocking(&app, move |app| {
        let plan = offboard_plan(app, &user)?;
        let tokens = app
            .auth
            .tokens(Some(&user))?
            .iter()
            .map(token_words)
            .collect();
        let teams_kept = app
            .auth
            .teams()?
            .into_iter()
            .filter(|t| t.members.contains(&user) && !plan.teams.contains(&t.name))
            .map(|t| t.name)
            .collect();
        Ok((plan, tokens, teams_kept))
    })
    .await?;
    Ok(render(&OffboardPage {
        s,
        plan,
        tokens,
        teams_kept,
    }))
}

#[derive(Template)]
#[template(path = "people_offboarded.html")]
struct Offboarded {
    user: String,
    said: String,
    /// The linked accounts kept until they are let back in.
    linked: usize,
}

/// The plan applied, once (server admins): what it did, said in place.
pub(crate) async fn offboard_apply(
    State(app): St,
    v: Viewer,
    Path(user): Path<String>,
) -> Response {
    match api::access::offboard_post(State(app), v.who(), Path(user.clone())).await {
        Ok(Json(done)) => {
            let n = |k: &str| done[k].as_array().map_or(0, Vec::len);
            let mut did = Vec::new();
            match done["sessions"].as_i64().unwrap_or(0) {
                0 => {}
                1 => did.push("logged out 1 browser".to_string()),
                b => did.push(format!("logged out {b} browsers")),
            }
            match n("tokens") {
                0 => {}
                1 => did.push("deleted 1 token".into()),
                t => did.push(format!("deleted {t} tokens")),
            }
            match n("teams") {
                0 => {}
                1 => did.push("took them out of 1 team".into()),
                t => did.push(format!("took them out of {t} teams")),
            }
            let said = match did.is_empty() {
                true => format!("Locked {user} out."),
                false => format!("Locked {user} out: {}.", and_words(&did)),
            };
            // Lane y (P10d): kept while locked out, unlinked when let
            // back in.
            let linked = n("identities");
            render(&Offboarded { user, said, linked })
        }
        Err(e) => {
            let mut r = err_part(e);
            let h = r.headers_mut();
            h.insert("HX-Retarget", HeaderValue::from_static("#offboard-result"));
            h.insert("HX-Reswap", HeaderValue::from_static("innerHTML"));
            r
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How each signs in, in the list's words: the second step after a
    /// password; an integration alone has no password; the pill only
    /// where this server asks it and there is a password to follow.
    #[test]
    fn signs_with_words() {
        let w = |password, ldap: &[&str], sso: &[&str], app, key| Ways {
            password,
            ldap: ldap.iter().map(|s| s.to_string()).collect(),
            sso: sso.iter().map(|s| s.to_string()).collect(),
            app,
            key,
        };
        assert_eq!(
            signs_with(&w(true, &[], &[], true, false), true),
            ("Password, then app".into(), false, "")
        );
        assert_eq!(
            signs_with(&w(true, &[], &["hub"], true, true), false),
            ("Password or hub, then app or key".into(), false, "")
        );
        assert_eq!(
            signs_with(&w(false, &["corp"], &[], false, false), true),
            ("corp password".into(), false, "No second step")
        );
        assert_eq!(
            signs_with(&w(false, &[], &["sso"], false, false), true),
            ("sso".into(), true, "")
        );
        assert_eq!(
            signs_with(&w(true, &[], &[], false, false), false),
            ("Password".into(), false, "")
        );
        assert_eq!(
            signs_with(&w(false, &[], &[], false, false), true),
            ("No way in".into(), false, "")
        );
    }
}
