// SPDX-License-Identifier: AGPL-3.0-only

//! Users and teams.

use super::*;

// ---- people ----

pub struct UserRow {
    pub name: String,
    pub admin: bool,
    pub disabled: bool,
    pub created: String,
    /// Repositories the user may use, with the role (as enforced).
    pub repos: Vec<(String, String)>,
}

pub struct TeamRow {
    pub name: String,
    /// Its members, and whether each is an admin of it.
    pub members: Vec<(String, bool)>,
    /// Whether the viewer changes its members: a server admin, or one
    /// of its admins.
    pub manage: bool,
    /// What it reaches (to those who manage it): a repository, or `*`,
    /// and the role.
    pub reaches: Vec<(String, String)>,
}

#[derive(Template)]
#[template(path = "people.html")]
pub(crate) struct PeoplePage {
    pub(crate) s: Shell,
    /// Someone to grant rights on * to: a user not a server admin, a team.
    pub(crate) grantable: bool,
    pub(crate) users: Vec<UserRow>,
    pub(crate) teams: Vec<TeamRow>,
    /// Users to add to a team, picked from a list (a server admin's).
    pub(crate) pick: Vec<String>,
    pub(crate) global: Vec<GrantRow>,
}

/// The teams of a user who is not a server admin: theirs, and the
/// buttons of those they are an admin of.
#[derive(Template)]
#[template(path = "teams.html")]
pub(crate) struct TeamsPage {
    pub(crate) s: Shell,
    pub(crate) teams: Vec<TeamRow>,
    /// None: a team admin names the user to add (the list of users is
    /// the server admins').
    pub(crate) pick: Vec<String>,
}

/// The rows of `teams`, as the viewer `me` sees them (all managed by a
/// server admin, None).
fn team_rows(app: &App, teams: Vec<crate::auth::Team>, me: Option<&str>) -> Result<Vec<TeamRow>> {
    teams
        .into_iter()
        .map(|t| {
            let manage = me.is_none_or(|me| t.admins.iter().any(|a| a == me));
            let reaches = if manage {
                app.auth
                    .team_grants(&t.name)?
                    .into_iter()
                    .map(|g| (g.repo, g.role.as_str().to_string()))
                    .collect()
            } else {
                Vec::new()
            };
            Ok(TeamRow {
                members: t
                    .members
                    .iter()
                    .map(|m| (m.clone(), t.admins.contains(m)))
                    .collect(),
                name: t.name,
                manage,
                reaches,
            })
        })
        .collect()
}

/// The teams page: a server admin's is Users & teams.
pub(crate) async fn teams_page(st: St, v: Viewer) -> Response {
    if v.caller.is_admin() {
        return Redirect::to("/admin/people").into_response();
    }
    let s = v.shell("teams").await;
    page(s, teams_page_of(st, v).await)
}

async fn teams_page_of(State(app): St, v: Viewer) -> Result<Response> {
    let me = v.s.user.clone();
    let teams = api::blocking(&app, move |app| {
        let mine: Vec<_> = app
            .auth
            .teams()?
            .into_iter()
            .filter(|t| t.members.contains(&me))
            .collect();
        team_rows(app, mine, Some(&me))
    })
    .await?;
    Ok(render(&TeamsPage {
        s: v.shell("teams").await,
        teams,
        pick: Vec::new(),
    }))
}

pub(crate) async fn people_page(st: St, v: Viewer) -> Response {
    let s = v.shell("people").await;
    page(s, people_page_of(st, v).await)
}

async fn people_page_of(State(app): St, v: Viewer) -> Result<Response> {
    app.require_admin(&v.caller)?;
    // Users, what each may use, teams and grants on every repository,
    // read on a blocking thread.
    let (users, teams, global) = api::blocking(&app, |app| {
        let all = app.engine.repos()?;
        let users: Vec<UserRow> = app
            .auth
            .users()?
            .into_iter()
            .map(|u| UserRow {
                repos: if u.admin {
                    Vec::new()
                } else {
                    let caller = Caller {
                        user: Some(u.clone()),
                        scope: None,
                    };
                    all.iter()
                        .filter_map(|r| {
                            app.auth
                                .role(&caller, &r.name, pkgpod_proto::Visibility::Private)
                                .map(|role| (r.name.clone(), role.as_str().to_string()))
                        })
                        .collect()
                },
                name: u.name,
                admin: u.admin,
                disabled: u.disabled,
                created: when(Some(u.created)),
            })
            .collect();
        let teams = team_rows(app, app.auth.teams()?, None)?;
        let global: Vec<GrantRow> = app
            .auth
            .grants(Some("*"))?
            .into_iter()
            .map(|g| GrantRow {
                subject: g.subject,
                role: g.role.as_str().into(),
            })
            .collect();
        Ok((users, teams, global))
    })
    .await?;
    Ok(render(&PeoplePage {
        s: v.shell("people").await,
        grantable: users.iter().any(|u: &UserRow| !u.admin) || !teams.is_empty(),
        pick: users.iter().map(|u| u.name.clone()).collect(),
        users,
        teams,
        global,
    }))
}

pub(crate) fn refresh() -> Response {
    let mut r = StatusCode::NO_CONTENT.into_response();
    r.headers_mut()
        .insert("HX-Refresh", HeaderValue::from_static("true"));
    r
}

pub(crate) async fn user_create(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let req = api::UserReq {
        name: form_get(&form, "name").trim().to_string(),
        password: form_get(&form, "password").to_string(),
        admin: form_get(&form, "admin") == "on",
    };
    match api::user_create(State(app), v.who(), Json(req)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn user_change(
    State(app): St,
    v: Viewer,
    Path(user): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let flag = |k: &str| match form_get(&form, k) {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    };
    let req = api::UserPatch {
        password: Some(form_get(&form, "password").to_string()).filter(|p| !p.is_empty()),
        admin: flag("admin"),
        disabled: flag("disabled"),
        // A password set here is a reset: the user's tokens go with
        // the old one, as with `pkgpod admin password`.
        keep_tokens: false,
    };
    match api::user_patch(State(app), v.who(), Path(user), Json(req)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn user_delete(State(app): St, v: Viewer, Path(user): Path<String>) -> Response {
    match api::user_delete(State(app), v.who(), Path(user)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn team_create(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let req = api::teams::TeamReq {
        name: form_get(&form, "name").trim().to_string(),
        admin: Some(form_get(&form, "admin").to_string()),
    };
    match api::teams::team_create(State(app), v.who(), Json(req)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn team_delete(State(app): St, v: Viewer, Path(team): Path<String>) -> Response {
    match api::teams::team_delete(State(app), v.who(), Path(team)).await {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}

/// A change of a team's members: `user` added, taken out (`remove`),
/// or made an admin of it or a member again (`role`).
pub(crate) async fn member(
    State(app): St,
    v: Viewer,
    Path(team): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    use api::teams::{admin_add, admin_remove, member_add, member_remove};
    let user = form_get(&form, "user").trim().to_string();
    let at = Path((team, user));
    let (st, who) = (State(app), v.who());
    let r = match (form_get(&form, "remove"), form_get(&form, "role")) {
        ("1", _) => member_remove(st, who, at).await,
        (_, "admin") => admin_add(st, who, at).await,
        (_, "member") => admin_remove(st, who, at).await,
        _ => member_add(st, who, at).await,
    };
    match r {
        Ok(_) => refresh(),
        Err(e) => err_part(e),
    }
}
