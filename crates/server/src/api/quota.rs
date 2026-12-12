// SPDX-License-Identifier: AGPL-3.0-only

//! Lane d (P10b): what a repository holds and its quota
//! ([`crate::ops::quota`]): `GET /api/v1/repos/{repo}/usage` for its
//! readers, `POST /api/v1/repos/{repo}/usage/measure` for its admins.

use axum::Json;
use axum::extract::{Path, State};
use serde_json::Value;

use super::{St, Who, blocking};
use crate::Result;
use crate::auth::Role;

/// What repository `repo` holds as last measured, with what was
/// committed since (`used`), its quota and how full it is.
pub(crate) async fn repo_usage(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        Ok(Json(crate::ops::quota::usage_json(app, &r)?))
    })
    .await
}

/// Measures what hosted repository `repo` holds now, and answers it as
/// [`repo_usage`] does.
pub(crate) async fn repo_usage_measure(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Admin)?;
        if r.kind != pkgpod_engine::Kind::Hosted {
            return Err(crate::Error::Invalid(format!(
                "{repo} is a {} repository: only hosted ones are measured",
                r.kind.as_str()
            )));
        }
        app.engine.measure(&r)?;
        Ok(Json(crate::ops::quota::usage_json(app, &r)?))
    })
    .await
}
