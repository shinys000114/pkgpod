// SPDX-License-Identifier: AGPL-3.0-only

//! Lane k (P12a): the server's logo (Server › Branding), set and
//! removed by a server admin; anyone reads it where the pages show it
//! ([`crate::ops::brand::answer`]). Its name and accent are settings
//! as the others are (PATCH /api/v1/settings).

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use serde_json::Value;

use super::{St, Who, blocking};
use crate::Result;

/// `PUT /api/v1/settings/logo`: the logo set to the body, an SVG or a
/// PNG of at most 64 KiB (server admins).
pub(crate) async fn logo_put(State(app): St, Who(c): Who, body: Bytes) -> Result<Json<Value>> {
    blocking(&app, move |app| crate::ops::brand::set_logo(app, &c, &body))
        .await
        .map(Json)
}

/// `DELETE /api/v1/settings/logo`: no logo (server admins).
pub(crate) async fn logo_delete(State(app): St, Who(c): Who) -> Result<Json<Value>> {
    blocking(&app, move |app| crate::ops::brand::remove_logo(app, &c))
        .await
        .map(Json)
}
