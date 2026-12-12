// SPDX-License-Identifier: AGPL-3.0-only

//! One's console sessions (lane a, P10b): listed, ended one by one or
//! all but the one asking (a token asks from no session: all then); a
//! server admin ends all of a user's. Ending is audited as a logout.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use serde_json::{Value, json};

use super::{Who, blocking, cookie, session_cookie};
use crate::{App, Error, Result};

type St = State<Arc<App>>;

/// The session asking, if it is one: its cookie, when no Authorization
/// header came (which [`Who`] takes first).
fn this_session(app: &App, h: &HeaderMap) -> Option<String> {
    if h.contains_key(header::AUTHORIZATION) {
        return None;
    }
    cookie(h, session_cookie(app, h))
}

pub(crate) async fn my_sessions(State(app): St, Who(c): Who, h: HeaderMap) -> Result<Json<Value>> {
    let u = app.require_user(&c)?.clone();
    let cur = this_session(&app, &h);
    blocking(&app, move |app| {
        Ok(Json(json!(app.auth.sessions_of(u.id, cur.as_deref())?)))
    })
    .await
}

pub(crate) async fn my_session_end(
    State(app): St,
    Who(c): Who,
    Path(id): Path<String>,
) -> Result<StatusCode> {
    let u = app.require_user(&c)?.clone();
    blocking(&app, move |app| {
        if !app.auth.end_session_of(u.id, &id)? {
            return Err(Error::NotFound(format!("you have no session {id}")));
        }
        app.auth.audit(
            &u.name,
            "logout",
            &u.name,
            &format!("session {id}, ended from the API"),
        );
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// "1 session", "2 sessions".
fn sessions(n: usize) -> String {
    match n {
        1 => "1 session".into(),
        n => format!("{n} sessions"),
    }
}

pub(crate) async fn my_sessions_end(
    State(app): St,
    Who(c): Who,
    h: HeaderMap,
) -> Result<Json<Value>> {
    let u = app.require_user(&c)?.clone();
    let cur = this_session(&app, &h);
    blocking(&app, move |app| {
        let n = app.auth.end_sessions_of(u.id, cur.as_deref())?;
        let what = if cur.is_some() { "other " } else { "" };
        app.auth.audit(
            &u.name,
            "logout",
            &u.name,
            &format!("{what}{}, ended from the API", sessions(n)),
        );
        Ok(Json(json!({"ended": n})))
    })
    .await
}

pub(crate) async fn user_sessions_end(
    State(app): St,
    Who(c): Who,
    Path(user): Path<String>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        let u = app.auth.user(&user)?;
        let n = app.auth.end_sessions_of(u.id, None)?;
        app.auth.audit(
            c.name(),
            "logout",
            &user,
            &format!("{}, ended by a server admin", sessions(n)),
        );
        Ok(Json(json!({"user": user, "ended": n})))
    })
    .await
}
