// SPDX-License-Identifier: AGPL-3.0-only

//! Teams, `/api/v1/teams`. Server admins make and delete them and name
//! a new team's first admin. A team's admins (and server admins) add
//! users there are to it and take them out, and make its members admins
//! of it or members again; they make no user. Its last admin is taken
//! away (out, or made a member) by a server admin only. What a team
//! reaches is its grants, which repositories' admins give; its admins
//! read them. Every change of a team's members is in the audit log
//! (`team member`).

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, put};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{St, Who, blocking};
use crate::auth::{Caller, ChangedBy, MemberChange, Role, TeamRole};
use crate::{App, Error, Result};

pub fn router() -> Router<Arc<App>> {
    Router::new()
        .route("/api/v1/teams", get(teams).post(team_create))
        .route("/api/v1/teams/{team}", get(team_get).delete(team_delete))
        .route(
            "/api/v1/teams/{team}/members/{user}",
            put(member_add).delete(member_remove),
        )
        .route(
            "/api/v1/teams/{team}/admins/{user}",
            put(admin_add).delete(admin_remove),
        )
}

/// What `c` is to team `team` as one who is no server admin: its role
/// there. One not in it is told there is no such team, as of a team
/// there is not, and a member that only admins may do `what`.
fn role_in(app: &App, c: &Caller, team: &str, what: &str) -> Result<()> {
    let u = app.require_user(c)?;
    match app.auth.team_role(team, u.id) {
        Ok(Some(TeamRole::Admin)) => Ok(()),
        Ok(Some(TeamRole::Member)) => Err(Error::Forbidden(format!(
            "only team {team}'s admins and server admins {what}"
        ))),
        Ok(None) | Err(Error::NotFound(_)) => Err(Error::NotFound(format!("no team {team}"))),
        Err(e) => Err(e),
    }
}

/// Whether `c` changes a team's members as a server admin (who may
/// take its last admin away) or as one of its admins, which the write
/// that makes the change checks ([`crate::auth::Auth::change_member`]).
/// A team admin changes it with all its user's rights: a session, a
/// password, or a token of role admin that names no repository, as a
/// server admin does; a token that writes (`pkgpod login`'s) changes no
/// team.
fn manager(app: &App, c: &Caller) -> Result<ChangedBy> {
    if c.is_admin() {
        return Ok(ChangedBy::ServerAdmin);
    }
    let u = app.require_user(c)?;
    if let Some(s) = &c.scope
        && (!s.repos.is_empty() || s.role < Role::Admin || s.exchanged)
    {
        return Err(Error::Forbidden(
            "a team is changed with a password, a session or a token of role admin \
             that names no repository (pkgpod login --admin)"
                .into(),
        ));
    }
    Ok(ChangedBy::TeamAdmin(u.id))
}

/// Teams: all for server admins; for others, their own.
pub(crate) async fn teams(State(app): St, Who(c): Who) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        let u = app.require_user(&c)?;
        let mut all = app.auth.teams()?;
        if !c.is_admin() {
            all.retain(|t| t.members.contains(&u.name));
        }
        Ok(Json(json!(all)))
    })
    .await
}

/// A team, its members and admins, and what it reaches (its grants):
/// for server admins and the team's own admins. A token limited to some
/// repositories is told of grants on those alone.
pub(crate) async fn team_get(
    State(app): St,
    Who(c): Who,
    Path(team): Path<String>,
) -> Result<Json<Value>> {
    blocking(&app, move |app| {
        if !c.is_admin() {
            role_in(app, &c, &team, "read what it reaches")?;
        }
        let t = app.auth.team(&team)?;
        let grants: Vec<Value> = app
            .auth
            .team_grants(&team)?
            .into_iter()
            .filter(|g| c.in_scope(&g.repo))
            .map(|g| json!({"repo": g.repo, "role": g.role}))
            .collect();
        Ok(Json(json!({
            "name": t.name,
            "members": t.members,
            "admins": t.admins,
            "grants": grants,
        })))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TeamReq {
    pub(crate) name: String,
    /// Its first admin, a user there is.
    #[serde(default)]
    pub(crate) admin: Option<String>,
}

pub(crate) async fn team_create(
    State(app): St,
    Who(c): Who,
    Json(req): Json<TeamReq>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        let admin = req
            .admin
            .as_deref()
            .map(str::trim)
            .filter(|a| !a.is_empty());
        app.auth.create_team(&req.name, admin)?;
        app.auth.audit(c.name(), "team create", &req.name, "");
        if let Some(a) = admin {
            app.auth
                .audit(c.name(), "team member", &req.name, &format!("+{a} admin"));
        }
        Ok(StatusCode::CREATED)
    })
    .await
}

pub(crate) async fn team_delete(
    State(app): St,
    Who(c): Who,
    Path(team): Path<String>,
    Query(q): Query<crate::destroy::ConfirmQ>,
) -> Result<StatusCode> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        // Lane d (P10b): what goes with the team, asked first.
        let call = crate::destroy::call(
            "DELETE",
            &format!("/api/v1/teams/{team}"),
            &serde_json::Value::Null,
        );
        crate::destroy::confirmed_if(
            app,
            &c,
            &call,
            q.id(),
            || crate::destroy::team_loss(app, &team).map(Some),
            || crate::destroy::may_server(&c),
        )?;
        app.auth.delete_team(&team)?;
        app.auth.audit(c.name(), "team delete", &team, "");
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// Makes `change` to `user` in `team` for `c`, and its audit row if it
/// changed anything.
async fn change(
    app: Arc<App>,
    c: Caller,
    team: String,
    user: String,
    change: MemberChange,
) -> Result<StatusCode> {
    blocking(&app, move |app| {
        let by = manager(app, &c)?;
        let done = app.auth.change_member(&team, &user, change, by)?;
        if let Some(d) = done {
            app.auth.audit(c.name(), "team member", &team, &d);
        }
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// Puts a user in the team as a member (one there keeps their role).
pub(crate) async fn member_add(
    State(app): St,
    Who(c): Who,
    Path((team, user)): Path<(String, String)>,
) -> Result<StatusCode> {
    change(app, c, team, user, MemberChange::Join).await
}

/// Takes a member, an admin too, out of the team.
pub(crate) async fn member_remove(
    State(app): St,
    Who(c): Who,
    Path((team, user)): Path<(String, String)>,
) -> Result<StatusCode> {
    change(app, c, team, user, MemberChange::Leave).await
}

/// Makes a user an admin of the team, putting them in it if not yet.
pub(crate) async fn admin_add(
    State(app): St,
    Who(c): Who,
    Path((team, user)): Path<(String, String)>,
) -> Result<StatusCode> {
    change(app, c, team, user, MemberChange::Admin).await
}

/// Makes an admin of the team a member of it again.
pub(crate) async fn admin_remove(
    State(app): St,
    Who(c): Who,
    Path((team, user)): Path<(String, String)>,
) -> Result<StatusCode> {
    change(app, c, team, user, MemberChange::Unadmin).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Scope;

    fn caller(app: &App, user: &str, scope: Option<Scope>) -> Who {
        Who(Caller {
            user: Some(app.auth.user(user).unwrap()),
            scope,
        })
    }

    /// The team's audit rows: action, kind and detail, oldest first.
    fn rows(app: &App) -> Vec<(String, String, String)> {
        app.db
            .read(|c| {
                let mut st = c.prepare(
                    "SELECT action, kind, detail FROM audit WHERE target = 'acme' ORDER BY id",
                )?;
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
    }

    /// A team admin's changes, with a session or a token of role admin,
    /// are audited as done to the team, a change that did nothing not;
    /// a token that writes changes nothing, nor does one of the team who
    /// is no admin of it, and one not in it is told there is no team.
    #[tokio::test(flavor = "multi_thread")]
    async fn teams_changes_are_a_team_admins_and_audited_as_the_teams() {
        let (_d, app) = crate::serving::proxy::tests::app();
        for u in ["root", "hello", "dev", "ops"] {
            app.auth.create_user(u, "password1", u == "root").unwrap();
        }
        let req = TeamReq {
            name: "acme".into(),
            admin: Some("hello".into()),
        };
        let root = caller(&app, "root", None);
        team_create(State(app.clone()), root, Json(req))
            .await
            .unwrap();
        let at = |u: &str| Path(("acme".to_string(), u.to_string()));
        let session = || caller(&app, "hello", None);
        member_add(State(app.clone()), session(), at("dev"))
            .await
            .unwrap();
        member_add(State(app.clone()), session(), at("dev"))
            .await
            .unwrap();
        let admin_token = Scope {
            role: Role::Admin,
            ..Default::default()
        };
        let token = caller(&app, "hello", Some(admin_token));
        admin_add(State(app.clone()), token, at("dev"))
            .await
            .unwrap();
        let write = Scope {
            role: Role::Write,
            ..Default::default()
        };
        let writes = caller(&app, "hello", Some(write));
        let e = member_add(State(app.clone()), writes, at("ops")).await;
        assert!(matches!(e, Err(Error::Forbidden(_))), "{e:?}");
        let ops = caller(&app, "ops", None);
        let e = member_add(State(app.clone()), ops, at("ops")).await;
        assert!(
            matches!(&e, Err(Error::NotFound(m)) if m == "no team acme"),
            "{e:?}"
        );
        admin_remove(State(app.clone()), session(), at("dev"))
            .await
            .unwrap();
        let dev = caller(&app, "dev", None);
        let e = member_remove(State(app.clone()), dev, at("hello")).await;
        assert!(matches!(e, Err(Error::Forbidden(_))), "{e:?}");
        let r = |a: &str, k: &str, d: &str| (a.to_string(), k.to_string(), d.to_string());
        assert_eq!(
            rows(&app),
            [
                r("team create", "team", ""),
                r("team member", "team", "+hello admin"),
                r("team member", "team", "+dev"),
                r("team member", "team", "dev admin"),
                r("team member", "team", "dev member"),
            ]
        );
    }
}
