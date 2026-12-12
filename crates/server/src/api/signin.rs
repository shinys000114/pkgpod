// SPDX-License-Identifier: AGPL-3.0-only

//! Sign-in integrations (server admins): `/api/v1/signin`, their group
//! rules ([`crate::sso::store`]).

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::Result;
use crate::sso::store::{self, Integration};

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

pub(crate) async fn signin_delete(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    blocking(&app, move |app| store::remove(app, c.name(), &name)).await?;
    Ok(StatusCode::NO_CONTENT)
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

pub(crate) async fn my_identity_delete(
    State(app): St,
    Who(c): Who,
    Path(id): Path<i64>,
) -> Result<StatusCode> {
    blocking(&app, move |app| {
        let u = app.require_user(&c)?;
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

pub(crate) async fn user_identity_delete(
    State(app): St,
    Who(c): Who,
    Path((user, id)): Path<(String, i64)>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        let u = app.auth.user(&user)?;
        crate::sso::accounts::unlink(app, c.name(), &u, id, false)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
