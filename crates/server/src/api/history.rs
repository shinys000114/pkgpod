// SPDX-License-Identifier: AGPL-3.0-only

//! The versions of a file of a hosted files repository,
//! `/api/v1/repos/{repo}/history?path=`: what the paths its
//! `file_history` rules match keep ([`pkgpod_engine::history`]),
//! newest first, the current one marked. A removed file's versions are
//! listed here (none current) as long as they are kept; the directory
//! listing shows only files that are there.

use axum::Json;
use axum::extract::{Path, Query, State};
use pkgpod_engine::Kind;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::auth::Role;
use crate::{Error, Result};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HistoryQ {
    #[serde(default)]
    pub(crate) path: String,
}

/// The versions of the file at `?path=`: an empty list for a file that
/// keeps none, 404 where neither a file nor a version of one is.
pub(crate) async fn history(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<HistoryQ>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        if r.kind != Kind::Hosted || !app.registry.tree(&r.format).plain {
            return Err(Error::Invalid(format!(
                "{repo} keeps no versions of files: only a hosted files repository does"
            )));
        }
        let path = q.path.trim_matches('/');
        if path.is_empty() {
            return Err(Error::Invalid("name the file: ?path=".into()));
        }
        let versions = app.engine.file_history(&r, path)?;
        if versions.is_empty() {
            let there = match app.engine.current(&r)? {
                Some(v) => app.engine.objects().resolve(&v.root, path)?.is_some(),
                None => false,
            };
            if !there {
                return Err(Error::NotFound(format!(
                    "{repo} has no {path}, nor versions of it"
                )));
            }
        }
        Ok(Json(json!({"path": path, "versions": versions})))
    })
    .await
}
