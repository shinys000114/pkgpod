// SPDX-License-Identifier: AGPL-3.0-only

//! `GET /api/v1/doctor` (server admins): what is wrong with the running
//! server, each finding with what fixes it ([`crate::ops::doctor`]);
//! `pkgpod doctor` shows it to a server admin.

use std::sync::Arc;

use axum::routing::get;
use axum::{Json, Router};
use serde_json::Value;

use super::{St, Who};
use crate::ops::doctor;
use crate::{App, Result};

pub fn router() -> Router<Arc<App>> {
    Router::new().route("/api/v1/doctor", get(doctor))
}

/// The running server's checks: `{"status": ok|warn|fail, "items": [...]}`.
pub(crate) async fn doctor(axum::extract::State(app): St, Who(c): Who) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let items = doctor::running(&app).await;
    Ok(Json(doctor::report(&items)))
}
