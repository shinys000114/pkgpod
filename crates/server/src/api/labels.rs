// SPDX-License-Identifier: AGPL-3.0-only

//! A repository's labels, `/api/v1/repos/{repo}/labels`: their list,
//! for those who may read it, and their protection, set by its admins.
//! A protected label is neither moved nor removed (409) until it is
//! unprotected; its version stays whatever retention keeps, as every
//! labelled version does. A label is made, moved and removed by the
//! handlers beside the versions' ([`super::label`], [`super::unlabel`]).

use axum::Json;
use axum::extract::{Path, State};
use pkgpod_engine::Label;
use serde::Deserialize;

use super::{St, Who, blocking};
use crate::Result;
use crate::auth::Role;

/// The labels of a repository, by name.
pub(crate) async fn labels(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
) -> Result<Json<Vec<Label>>> {
    blocking(&app, move |app| {
        app.repo_for(&c, &repo, Role::Read)?;
        Ok(Json(app.engine.labels(&repo)?))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LabelPatch {
    pub(crate) protected: bool,
}

/// Protects or unprotects a label (repository admin): the label as it
/// is now. A change is audited (`label protect`, `label unprotect`);
/// one that leaves it as it was is not.
pub(crate) async fn label_patch(
    State(app): St,
    Who(c): Who,
    Path((repo, label)): Path<(String, String)>,
    Json(req): Json<LabelPatch>,
) -> Result<Json<Label>> {
    blocking(&app, move |app| {
        let _held = app.hold_names();
        app.repo_for(&c, &repo, Role::Admin)?;
        if app
            .engine
            .set_label_protected(&repo, &label, req.protected)?
        {
            let action = if req.protected {
                "label protect"
            } else {
                "label unprotect"
            };
            app.auth.audit(c.name(), action, &repo, &label);
        }
        let now = app
            .engine
            .labels(&repo)?
            .into_iter()
            .find(|l| l.name == label);
        Ok(Json(now.ok_or_else(|| {
            pkgpod_engine::Error::NotFound(format!("{repo} has no label {label}"))
        })?))
    })
    .await
}
