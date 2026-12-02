// SPDX-License-Identifier: AGPL-3.0-only

//! Login locks lifted by a server admin ([`crate::auth::lockout`]).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use serde_json::{Value, json};

use crate::api::{Who, blocking};
use crate::{App, Result};

/// Lifts a user's login locks, from every address, and clears its
/// counts of failed logins (server admins), as `pkgpod admin unlock`
/// does on the server's machine.
pub(crate) async fn user_unlock(
    State(app): State<Arc<App>>,
    Who(c): Who,
    Path(user): Path<String>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        let n = app.auth.unlock(&user)?;
        let detail = match n {
            1 => "1 lock".to_string(),
            n => format!("{n} locks"),
        };
        app.auth.audit(c.name(), "login unlock", &user, &detail);
        Ok(Json(json!({"user": user, "unlocked": n})))
    })
    .await
}
