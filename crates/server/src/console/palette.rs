// SPDX-License-Identifier: AGPL-3.0-only

//! Lane k (P12a): what the command palette (Ctrl-K) offers the viewer,
//! read once when it first opens (`GET /palette`): the pages they may
//! go to, the repositories they may read, and what they may do (sync a
//! mirror, upload to a hosted repository: as their role there lets
//! them, by [`crate::serving::role`]). Nothing here decides a right of
//! its own; a row the viewer cannot use is not in the answer. What a
//! page offers itself (copying its address, the theme, the shortcuts)
//! the script adds there.

use super::*;

/// A row of the palette: its words, where it goes or what it posts,
/// its key.
fn row(t: &str, href: &str, k: &str) -> Value {
    json!({"t": t, "href": href, "k": k})
}

/// `GET /palette`: the palette's rows for the viewer, as JSON.
pub(crate) async fn palette_json(State(app): St, AnonOk(v): AnonOk) -> Response {
    let c = v.caller.clone();
    let guest = v.guest();
    let out = api::blocking(&app, move |app| Ok(rows_of(app, &c, guest))).await;
    let mut r = match out {
        Ok(v) => Json(v).into_response(),
        Err(e) => return err_part(e),
    };
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// The palette's rows for caller `c` (one who has not logged in:
/// `guest`). Blocking: its database reads.
fn rows_of(app: &App, c: &Caller, guest: bool) -> Value {
    let admin = c.is_admin();
    let team_admin = !admin
        && c.user
            .as_ref()
            .is_some_and(|u| app.auth.is_team_admin(u.id));
    let mut go = vec![row("Repositories", "/", "g r")];
    if !guest {
        go.push(row("Activity", "/activity", "g a"));
        if admin || team_admin {
            go.push(row("People", "/people", ""));
        }
        if admin {
            go.push(row("Server", "/admin/server", ""));
            go.push(row("Server › Audit log", "/admin/server/audit", ""));
        }
        go.push(row("My account", "/account", ""));
        go.push(row("My tokens", "/account#tokens", ""));
    }
    let mut repos = Vec::new();
    let mut acts = Vec::new();
    if admin {
        acts.push(row("New repository", "/new", ""));
    }
    if !guest {
        acts.push(row("Make a token", "/account#tokens", ""));
    }
    for r in app.engine.repos().unwrap_or_default() {
        let Some(role) = crate::serving::role(app, c, &r) else {
            continue;
        };
        let at = format!("/r/{}", crate::serving::percent_encode(&r.name));
        let title = app
            .engine
            .format(&r.format)
            .map(|f| f.title().to_string())
            .unwrap_or_else(|_| r.format.clone());
        repos.push(json!({
            "t": r.name,
            "s": match r.kind {
                Kind::Hosted => "Hosted",
                Kind::Mirror => "Mirror",
                Kind::Proxy => "Proxy",
                Kind::Group => "Group",
            },
            "f": r.format,
            "fl": title,
            "href": at,
        }));
        if guest || role < Role::Write {
            continue;
        }
        match r.kind {
            Kind::Mirror => acts.push(json!({
                "t": format!("Sync {} now", r.name),
                "post": format!("/c/r/{}/sync", crate::serving::percent_encode(&r.name)),
            })),
            Kind::Hosted => acts.push(row(
                &format!("Upload to {}…", r.name),
                &format!("{at}?open=d-upload"),
                "",
            )),
            _ => {}
        }
    }
    if !guest && api::device::device_page(app).is_ok() {
        acts.push(row("Log in a device", "/device", ""));
    }
    json!({"go": go, "repos": repos, "acts": acts})
}
