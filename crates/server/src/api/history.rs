// SPDX-License-Identifier: AGPL-3.0-only

//! The versions of a file of a hosted files repository,
//! `/api/v1/repos/{repo}/history?path=`: what the paths its
//! `file_history` rules match keep ([`pkgpod_engine::history`]),
//! newest first, the current one marked. A removed file's versions are
//! listed here (none current) as long as they are kept; the directory
//! listing shows only files that are there. `DELETE ...&version=<n>`
//! deletes one that is not the file now, as S3's DeleteObjectVersion.

use axum::Json;
use axum::extract::{Path, Query, State};
use pkgpod_engine::Kind;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::auth::Role;
use crate::{App, Error, Result};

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
        let path = file_of(app, &r, &q.path)?;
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

/// The file `path` (`?path=`) names in repository `r`, which keeps
/// versions of files (a hosted files repository); else refused.
fn file_of<'a>(app: &App, r: &pkgpod_engine::RepoInfo, path: &'a str) -> Result<&'a str> {
    if r.kind != Kind::Hosted || !app.registry.tree(&r.format).plain {
        return Err(Error::Invalid(format!(
            "{} keeps no versions of files: only a hosted files repository does",
            r.name
        )));
    }
    let path = path.trim_matches('/');
    if path.is_empty() {
        return Err(Error::Invalid("name the file: ?path=".into()));
    }
    Ok(path)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeleteQ {
    #[serde(default)]
    pub(crate) path: String,
    #[serde(default)]
    pub(crate) version: String,
    /// Lane d (P10b): the id the first call answered ([`crate::destroy`]).
    #[serde(default)]
    pub(crate) confirm: Option<String>,
}

/// Deletes version `?version=` (its number) of the file at `?path=`, as
/// S3's DeleteObjectVersion: lane d (P10b), a repository admin's who may
/// destroy there ([`crate::destroy::may_repo`]; a token that writes
/// only under some paths, under them). The file there now is
/// not deleted so (409: remove or replace it first). Its number is not
/// given again; its blob is left to garbage collection. The version it
/// deleted.
pub(crate) async fn history_delete(
    State(app): St,
    Who(c): Who,
    Path(repo): Path<String>,
    Query(q): Query<DeleteQ>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let _held = app.hold_names();
        let (r, fence) = app.repo_to_write(&c, &repo)?;
        // Lane d (P10b): its admins, who may destroy there (below).
        app.repo_for(&c, &repo, Role::Admin)?;
        let path = file_of(app, &r, &q.path)?;
        if let Some(f) = &fence {
            f.check([path])?;
        }
        let seq: i64 = q
            .version
            .trim()
            .parse()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| {
                Error::Invalid(format!(
                    "version {:?}: the number of the version to delete (?version=)",
                    q.version
                ))
            })?;
        // Lane d (P10b): what it loses, asked first.
        let call = crate::destroy::call(
            "DELETE",
            &format!("/api/v1/repos/{repo}/history"),
            &json!({"path": path, "version": seq}),
        );
        crate::destroy::confirmed_if(
            app,
            &c,
            &call,
            q.confirm.as_deref(),
            || {
                let l = app.engine.loss_of_file_version(&r, path, seq)?;
                Ok(Some(crate::destroy::engine_loss(
                    &format!("Deleting {path} version {seq}"),
                    &l,
                )))
            },
            || crate::destroy::may_repo(app, &c, &repo),
        )?;
        let v = app.engine.delete_file_version(&r, path, seq)?;
        app.auth.audit(
            c.name(),
            "file version delete",
            &repo,
            &format!(
                "{path} version {seq} ({}, sha256 {})",
                v.name,
                v.sha256.hex()
            ),
        );
        Ok(Json(json!({"path": path, "deleted": v})))
    })
    .await
}
