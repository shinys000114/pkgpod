// SPDX-License-Identifier: AGPL-3.0-only

//! Sign-in integrations (server admins): `/api/v1/signin`, their group
//! rules ([`crate::sso::store`]).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::auth::Role;
use crate::sso::store::{self, Integration};
use crate::{App, Error, Result};

/// `i` as answered, with `warnings` when there are any.
fn answer(app: &crate::App, i: &Integration, warnings: Vec<String>) -> Result<Value> {
    let rules = store::rules_of(&app.db, i.id)?.len();
    let mut v = i.view(crate::ops::cli_dl::console_url(app).as_deref(), rules);
    if !warnings.is_empty() {
        v["warnings"] = json!(warnings);
    }
    Ok(v)
}

pub(crate) async fn signins(State(app): St, Who(c): Who) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let v = blocking(&app, |app| {
        let console = crate::ops::cli_dl::console_url(app);
        let counts = store::rule_counts(&app.db)?;
        Ok(store::all(&app.db)?
            .iter()
            .map(|i| i.view(console.as_deref(), counts.get(&i.id).copied().unwrap_or(0)))
            .collect::<Vec<_>>())
    })
    .await?;
    Ok(Json(json!(v)))
}

pub(crate) async fn signin_create(
    State(app): St,
    Who(c): Who,
    Json(n): Json<store::New>,
) -> Result<(StatusCode, Json<Value>)> {
    app.require_admin(&c)?;
    let v = blocking(&app, move |app| {
        let (i, warn) = store::create(app, c.name(), n)?;
        answer(app, &i, warn)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(v)))
}

pub(crate) async fn signin_get(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let v = blocking(&app, move |app| {
        answer(app, &store::named(&app.db, &name)?, Vec::new())
    })
    .await?;
    Ok(Json(v))
}

pub(crate) async fn signin_patch(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
    Json(p): Json<store::Patch>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let v = blocking(&app, move |app| {
        let (i, warn) = store::change(app, c.name(), &name, p)?;
        answer(app, &i, warn)
    })
    .await?;
    Ok(Json(v))
}

/// Removing an integration unlinks its accounts (a user with no
/// password and no other linked account can no longer sign in, and
/// adding the integration again does not give the account back) and
/// takes the team places its rules gave: asked first
/// ([`crate::destroy`]) where it has any.
pub(crate) async fn signin_delete(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
    Query(q): Query<crate::destroy::ConfirmQ>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        let call = crate::destroy::call("DELETE", &format!("/api/v1/signin/{name}"), &Value::Null);
        crate::destroy::confirmed_if(
            app,
            &c,
            &call,
            q.id(),
            || signin_loss(app, &name),
            || crate::destroy::may_server(&c),
        )?;
        store::remove(app, c.name(), &name)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// What removing integration `name` loses: its linked accounts (and the
/// users they leave with no way to sign in), and the team places its
/// group rules gave. None where it has neither.
fn signin_loss(app: &App, name: &str) -> Result<Option<(String, Value)>> {
    let i = store::named(&app.db, name)?;
    let (linked, stranded, places) = app.db.read(|c| {
        let strings = |q: &str| -> rusqlite::Result<Vec<String>> {
            c.prepare(q)?.query_map([i.id], |r| r.get(0))?.collect()
        };
        Ok::<_, rusqlite::Error>((
            strings(
                "SELECT u.name FROM identities x JOIN users u ON u.id = x.user
                 WHERE x.idp = ?1 ORDER BY u.name",
            )?,
            strings(
                "SELECT u.name FROM identities x JOIN users u ON u.id = x.user
                 WHERE x.idp = ?1 AND u.password IS NULL
                   AND NOT EXISTS (SELECT 1 FROM identities y WHERE y.user = u.id AND y.idp != ?1)
                 ORDER BY u.name",
            )?,
            strings(
                "SELECT u.name || ' in team ' || t.name FROM team_members m
                 JOIN users u ON u.id = m.user JOIN teams t ON t.id = m.team
                 WHERE m.source = ?1 ORDER BY t.name, u.name",
            )?,
        ))
    })?;
    if linked.is_empty() && places.is_empty() {
        return Ok(None);
    }
    // Lane c (P10c): what it has none of is not named ("0 team places").
    let count = crate::destroy::count;
    let mut parts = Vec::new();
    if !linked.is_empty() {
        let mut p = format!(
            "unlinks {}",
            count(linked.len() as u64, "account", "accounts")
        );
        if !stranded.is_empty() {
            p.push_str(&format!(
                " ({} can no longer sign in)",
                count(stranded.len() as u64, "user", "users")
            ));
        }
        parts.push(p);
    }
    if !places.is_empty() {
        parts.push(format!(
            "takes away {} its group rules gave",
            count(places.len() as u64, "team place", "team places")
        ));
    }
    let said = format!(
        "Removing sign-in integration {name} {}.",
        parts.join(" and ")
    );
    let mut names: Vec<String> = linked
        .iter()
        .map(|u| {
            if stranded.contains(u) {
                format!("{u}'s linked account ({u} can no longer sign in)")
            } else {
                format!("{u}'s linked account")
            }
        })
        .collect();
    names.extend(places.iter().cloned());
    Ok(Some((
        said,
        json!({"linked": linked, "stranded": stranded, "teams": places, "names": names}),
    )))
}

pub(crate) async fn signin_groups(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let v = blocking(&app, move |app| {
        let i = store::named(&app.db, &name)?;
        let rules: Vec<store::Rule> = store::rules_of(&app.db, i.id)?
            .into_iter()
            .map(|x| x.0)
            .collect();
        Ok(rules)
    })
    .await?;
    Ok(Json(json!(v)))
}

pub(crate) async fn signin_groups_put(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
    Json(rules): Json<Vec<store::Rule>>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let v = blocking(&app, move |app| {
        store::set_rules(app, c.name(), &name, rules)
    })
    .await?;
    Ok(Json(json!(v)))
}

// ---- linked accounts ----

/// `user`'s linked accounts, as answered.
fn identities_of(app: &crate::App, user: i64) -> Result<Value> {
    let list: Vec<Value> = crate::sso::accounts::of_user(app, user)?
        .iter()
        .map(|i| i.view())
        .collect();
    Ok(json!(list))
}

pub(crate) async fn my_identities(State(app): St, Who(c): Who) -> Result<Json<Value>> {
    let v = blocking(&app, move |app| {
        let u = app.require_user(&c)?;
        identities_of(app, u.id)
    })
    .await?;
    Ok(Json(v))
}

/// Unlinks one of the caller's linked accounts. Lane y (P10d): with
/// all its user's rights, as a team is changed: a session, a password,
/// or a token of role admin that names no repository; a token limited
/// to less (`pkgpod login`'s, which writes, a host's) unlinks nothing.
pub(crate) async fn my_identity_delete(
    State(app): St,
    Who(c): Who,
    Path(id): Path<i64>,
) -> Result<StatusCode> {
    blocking(&app, move |app| {
        let u = app.require_user(&c)?;
        if let Some(s) = &c.scope
            && (!s.repos.is_empty() || s.role < Role::Admin || s.exchanged)
        {
            return Err(Error::Forbidden(
                "an account is unlinked with a password, a session or a token of role admin \
                 that names no repository (pkgpod login --admin)"
                    .into(),
            ));
        }
        crate::sso::accounts::unlink(app, &u.name, u, id, true)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn user_identities(
    State(app): St,
    Who(c): Who,
    Path(user): Path<String>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let v = blocking(&app, move |app| {
        let u = app.auth.user(&user)?;
        identities_of(app, u.id)
    })
    .await?;
    Ok(Json(v))
}

/// A user's linked account unlinked by a server admin, even their only
/// way in: lane a (P10e) the answer says so (`no_way_in`, as
/// [`super::user_patch`]'s), a warning, not a refusal.
pub(crate) async fn user_identity_delete(
    State(app): St,
    Who(c): Who,
    Path((user, id)): Path<(String, i64)>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        let u = app.auth.user(&user)?;
        crate::sso::accounts::unlink(app, c.name(), &u, id, false)?;
        Ok(Json(json!({"no_way_in": app.auth.no_way_in(u.id)?})))
    })
    .await
}
