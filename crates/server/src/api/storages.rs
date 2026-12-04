// SPDX-License-Identifier: AGPL-3.0-only

//! Storages found offline (their directory without their mark,
//! [`pkgpod_engine::MARK`]): a storage's adoption,
//! `POST /api/v1/storages/{name}/adopt`, and what a request to a
//! repository there is answered. The server starts whatever it finds;
//! a storage found offline (a disk not mounted, another server's) only
//! takes its repositories out: they answer 503 in fixed words, and no
//! write, collection or sync touches its directory, until it is mounted
//! and the server started again, or it is adopted.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pkgpod_engine::{Kind, RepoInfo};
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::{App, Result};

/// What a request to a repository on a storage found offline is told.
pub const OFFLINE: &str = "the repository's storage is offline: try again later";

/// Takes the files in storage `name`'s directory for the storage's own
/// (server admin): its mark is written there, in place of none or of
/// another storage's, and it is online from now on.
pub(crate) async fn storage_adopt(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        let replaced = app.engine.adopt_storage(&name)?;
        let detail = match &replaced {
            Some(id) => format!("in place of the mark of storage id {id}"),
            None => String::new(),
        };
        app.auth.audit(c.name(), "storage adopt", &name, &detail);
        tracing::warn!("storage {name}: adopted by {} {detail}", c.name());
        // Online now: its disk read at once.
        app.disk.sample(app);
        Ok(Json(json!({"name": name, "replaced": replaced})))
    })
    .await
}

/// Whether repository `r` is on a storage found offline, or, a group,
/// lists one that is (a member skipped would let another answer for
/// its names, or answer 404 for what is there).
pub(crate) fn offline(app: &App, r: &RepoInfo) -> bool {
    if !app.engine.any_offline() {
        return false;
    }
    app.engine.offline(&r.storage).is_some()
        || r.kind == Kind::Group
            && r.setting_list("members").iter().any(|m| {
                app.served(pkgpod_engine::group::member_repo(m))
                    .is_ok_and(|s| app.engine.offline(&s.repo.storage).is_some())
            })
}

/// The answer to a request to a repository [`offline`]: 503, in fixed
/// words that name nothing of the server's.
pub(crate) fn unavailable() -> Response {
    let st = StatusCode::SERVICE_UNAVAILABLE;
    let mut r = (st, format!("{OFFLINE}\n")).into_response();
    pkgpod_proto::cache::set(r.headers_mut(), pkgpod_proto::cache::Class::Error, st);
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("300"));
    r
}
