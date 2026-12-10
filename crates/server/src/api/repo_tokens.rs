// SPDX-License-Identifier: AGPL-3.0-only

//! A repository's tokens (`/api/v1/repos/{repo}/tokens`): tokens of no
//! user that read that repository alone ([`crate::auth::repo_token`]),
//! made, listed and revoked by its admins; each made shown once.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use pkgpod_base::now;
use pkgpod_engine::Kind;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::auth::Role;
use crate::{Error, Result};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RepoTokenReq {
    name: String,
    /// Seconds it works for; none: until it is revoked.
    #[serde(default)]
    expires_in: Option<i64>,
}

/// The longest life asked for: as a user's token's (100 years).
const LONGEST: i64 = pkgpod_engine::settings::DAYS * 86_400;

/// Makes a token that reads the repository (its admins): the token,
/// once, and its record.
pub(crate) async fn repo_token_create(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Json(q): Json<RepoTokenReq>,
) -> Result<(StatusCode, Json<Value>)> {
    let out = blocking(&app, move |app| {
        // Not made for a repository being deleted meanwhile, whose name
        // its delete drops the tokens of.
        let _held = app.hold_names();
        let r = app.repo_for(&c, &repo, Role::Admin)?;
        if r.kind == Kind::Group {
            return Err(Error::Invalid(format!(
                "{} is a group, which reads its members with its caller's rights: \
                 make a token of each member",
                r.name
            )));
        }
        if let Some(n) = q.expires_in
            && !(1..=LONGEST).contains(&n)
        {
            return Err(Error::field(
                "expires_in",
                format!("{n} seconds: 1 to {LONGEST} (left out: never)"),
            ));
        }
        let mut expires = q.expires_in.map(|n| now() + n);
        // It lasts no longer than the token that makes it.
        if let Some(until) = c.scope.as_ref().and_then(|s| s.expires) {
            expires = Some(expires.map_or(until, |e| e.min(until)));
        }
        let (token, info) = app.auth.create_repo_token(&r.name, &q.name, expires)?;
        let until = match info.expires {
            Some(e) => format!("until {}", crate::serving::cooldown::utc(e)),
            None => "never expires".into(),
        };
        let detail = format!("{}{}, {until}", info.name, crate::auth::repo_token::MARK);
        app.auth
            .audit_repo(c.name(), "repo token create", r.id, &r.name, &detail);
        Ok(json!({"token": token, "info": info}))
    })
    .await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// The repository's tokens, the oldest first (its admins); none's
/// secret.
pub(crate) async fn repo_tokens(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Admin)?;
        Ok(Json(json!(app.auth.repo_tokens(&r.name)?)))
    })
    .await
}

/// Revokes token `id` of the repository (its admins).
pub(crate) async fn repo_token_revoke(
    State(app): St,
    Who(c): Who,
    Path((repo, id)): Path<(String, i64)>,
) -> Result<StatusCode> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Admin)?;
        let name = app
            .auth
            .revoke_repo_token(&r.name, id)?
            .ok_or_else(|| Error::NotFound(format!("{} has no token {id}", r.name)))?;
        let detail = format!("{name}{}", crate::auth::repo_token::MARK);
        app.auth
            .audit_repo(c.name(), "repo token revoke", r.id, &r.name, &detail);
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}
