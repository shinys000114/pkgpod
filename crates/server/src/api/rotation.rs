// SPDX-License-Identifier: AGPL-3.0-only

//! Rotating a signing key (server admins): `POST
//! /api/v1/keys/<name>/rotate` starts it ([`crate::auth::keys::Keys::rotate`]),
//! `DELETE` takes it back, `POST .../rotate/end` ends it now, as its end
//! would (lane p, P12a). Either way what the key signs is published
//! again soon ([`crate::jobs::republish::soon`]).

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::Result;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RotateReq {
    /// The key that signs in its place at the end.
    pub(crate) to: String,
    /// The days both sign.
    #[serde(default = "thirty")]
    pub(crate) days: i64,
}

fn thirty() -> i64 {
    30
}

pub(crate) async fn key_rotate(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
    Json(req): Json<RotateReq>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let k = blocking(&app, move |app| {
        let r = app.keys.rotate(&name, &req.to, req.days)?;
        let detail = format!("to {} until {}", r.to, r.ends);
        app.auth.audit(c.name(), "key rotate", &name, &detail);
        Ok(Json(json!(app.keys.get(&name)?)))
    })
    .await?;
    // What it signs for deb repositories is signed by both from now on.
    crate::jobs::republish::soon(&app);
    Ok(k)
}

pub(crate) async fn key_rotate_cancel(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        let r = app.keys.cancel_rotation(&name)?;
        app.auth.audit(c.name(), "key rotate cancel", &name, &r.to);
        Ok(())
    })
    .await?;
    crate::jobs::republish::soon(&app);
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/keys/<name>/rotate/end`: the rotation of key `name`
/// ended now, as the hourly check ends it once over: the next key in
/// its place (the default where it was, the key of the repositories
/// that named it), signing alone. Answers the next key.
pub(crate) async fn key_rotate_end(
    State(app): St,
    Who(c): Who,
    Path(name): Path<String>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let k = blocking(&app, move |app| {
        let r = app
            .keys
            .rotations()?
            .into_iter()
            .find(|r| r.from == name)
            .ok_or_else(|| crate::Error::NotFound(format!("key {name} is not being rotated")))?;
        crate::jobs::republish::end_rotation(app, &r, c.name())?;
        Ok(Json(json!(app.keys.get(&r.to)?)))
    })
    .await?;
    crate::jobs::republish::soon(&app);
    Ok(k)
}
