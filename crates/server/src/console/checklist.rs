// SPDX-License-Identifier: AGPL-3.0-only

//! Lane p (P12a): what setting a server up leaves, as its server admins
//! are shown it on the home page (loaded after it, so that the page's
//! own Needs you stays as cheap as it was) and under Server › Health:
//! its public address, a signing key, a backup directory, two-step
//! sign-in for server admins, and the first admin's password file
//! (deleted here, only the file the server wrote). Gone when all is
//! done; hidden from home until what is left changes.

use super::*;

/// The state row that keeps what was left when the list was hidden.
const HIDDEN: &str = "console_checklist_hidden";

/// A thing to set up, done or not.
pub(crate) struct Item {
    pub(crate) id: &'static str,
    pub(crate) title: String,
    pub(crate) done: bool,
    pub(crate) sub: String,
    /// Where it is done (empty: here, by `delete`).
    pub(crate) href: String,
    pub(crate) action: &'static str,
    /// The first admin's password file, which this list deletes.
    pub(crate) delete: String,
}

#[derive(Template)]
#[template(path = "checklist.html")]
pub(crate) struct ChecklistPart {
    pub(crate) items: Vec<Item>,
    pub(crate) done: usize,
    /// Drawn on the home page (Hide), or under Health.
    pub(crate) home: bool,
}

/// What is left to set up on this server, and what is done. Blocks.
pub(crate) fn items(app: &App) -> Vec<Item> {
    let item = |id, title: &str, done, sub: String, href: &str, action| Item {
        id,
        title: title.into(),
        done,
        sub,
        href: href.into(),
        action,
        delete: String::new(),
    };
    let mut out = Vec::new();
    let url = crate::ops::cli_dl::console_url(app).unwrap_or_default();
    out.push(match url.is_empty() {
        false => item("url", "Public address", true, format!("Done: {url} (console_url). Install lines and the CLI name it."), "", ""),
        true => item("url", "Public address", false, "Not yet: install lines and the CLI name the address each request came to (console_url).".into(), "/admin/server/serving#console-address", "Set it →"),
    });
    let keys = app.keys.list().unwrap_or_default();
    out.push(match keys.iter().find(|k| k.default && !k.missing) {
        Some(k) => item(
            "key",
            "A signing key",
            true,
            format!(
                "Done: {} signs the repositories that name no other.",
                k.name
            ),
            "",
            "",
        ),
        None => item(
            "key",
            "A signing key",
            false,
            "Not yet: signed repositories cannot publish until a key is added.".into(),
            "/admin/server/keys",
            "Add a key →",
        ),
    });
    out.push(match crate::ops::settings::BACKUP_DIR.text(&app.db) {
        Some(dir) => item("backup", "Backups", true, format!("Done: backups go into {dir} (backup_dir)."), "", ""),
        None => item("backup", "Backups", false, "Not yet: no backup directory is set (backup_dir), so Make a backup has nowhere to write.".into(), "/admin/server/storage#upkeep", "Set a directory →"),
    });
    let policy = crate::auth::keys::get_setting(&app.db, crate::ops::settings::TWO_FACTOR.name)
        .ok()
        .flatten();
    let alone: Vec<String> = match crate::auth::steps::policy_covers(policy.as_deref(), true) {
        true => Vec::new(),
        false => app
            .auth
            .users()
            .unwrap_or_default()
            .into_iter()
            .filter(|u| u.admin && !u.disabled)
            .filter(|u| !app.auth.two_step_on(u.id).unwrap_or(false))
            .map(|u| u.name)
            .collect(),
    };
    let title = "Two-step sign-in for server admins";
    out.push(match alone.as_slice() {
        [] => item(
            "two_step",
            title,
            true,
            "Done: every server admin signs in in two steps.".into(),
            "",
            "",
        ),
        names => {
            let who = match names {
                [one] => format!("{one} signs"),
                [rest @ .., last] => format!("{} and {last} sign", rest.join(", ")),
                [] => unreachable!(),
            };
            item(
                "two_step",
                title,
                false,
                format!("Not yet: {who} in with a password alone."),
                "/admin/server/signin",
                "Ask for it →",
            )
        }
    });
    if let Some(f) = app.auth.admin_file.as_ref() {
        let path = f.display().to_string();
        out.push(match f.exists() {
            false => item("admin_file", "The first admin's password file", true, "Done: the first start's password file is gone.".into(), "", ""),
            true => Item {
                delete: path.clone(),
                ..item(
                    "admin_file",
                    "The first admin's password file is still on disk",
                    false,
                    format!("Not yet: {path}. Changing that password takes it away; delete it once the password is kept elsewhere."),
                    "",
                    "",
                )
            },
        });
    }
    out
}

/// What is left, as the hidden list keeps it.
fn left_of(items: &[Item]) -> String {
    items
        .iter()
        .filter(|i| !i.done)
        .map(|i| i.id)
        .collect::<Vec<_>>()
        .join(",")
}

/// The list drawn: on the home page, unless nothing is left or it was
/// hidden with the same things left; under Health, while something is.
fn drawn(app: &App, home: bool) -> String {
    let items = items(app);
    let left = left_of(&items);
    if left.is_empty() {
        return String::new();
    }
    if home {
        let hidden = crate::auth::keys::get_state(&app.db, HIDDEN).ok().flatten();
        if hidden.as_deref() == Some(left.as_str()) {
            return String::new();
        }
    }
    ChecklistPart {
        done: items.iter().filter(|i| i.done).count(),
        items,
        home,
    }
    .render()
    .unwrap_or_default()
}

/// Health's list, for the Server page (none to who is not a server
/// admin). Blocks.
pub(crate) fn health_html(app: &App, c: &Caller) -> String {
    match c.is_admin() {
        true => drawn(app, false),
        false => String::new(),
    }
}

/// GET `/admin/checklist`: the home page's list, to server admins
/// (nothing to others, or when nothing is left).
pub(crate) async fn home_part(State(app): St, v: Viewer) -> Response {
    if !v.caller.is_admin() {
        return Html(String::new()).into_response();
    }
    let html = api::blocking(&app, |app| Ok(drawn(app, true)))
        .await
        .unwrap_or_default();
    Html(html).into_response()
}

/// POST `/c/checklist/hide`: the home page's list hidden until what is
/// left changes.
pub(crate) async fn hide(State(app): St, v: Viewer) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return err_part(e);
    }
    let res = api::blocking(&app, |app| {
        let left = left_of(&items(app));
        crate::auth::keys::set_state(&app.db, HIDDEN, Some(&left))
    })
    .await;
    match res {
        Ok(()) => {
            let mut r = Html(String::new()).into_response();
            super::plans::triggered(
                &mut r,
                json!({ "pkgpod-toast": "Hidden until something changes. Server › Health still lists them." }),
            );
            r
        }
        Err(e) => err_part(e),
    }
}

/// POST `/c/checklist/admin-file/delete` (`at` home or health): the
/// first admin's password file deleted: only the one the server wrote
/// ([`crate::auth::Auth::admin_file`]), nothing a form names. Lane s
/// (P12b): one already gone (deleted by hand, or by another admin
/// first) is said so, and no deletion is audited.
pub(crate) async fn admin_file_delete(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    if let Err(e) = app.require_admin(&v.caller) {
        return err_part(e);
    }
    let home = form_get(&form, "at") == "home";
    let c = v.caller.clone();
    let res = api::blocking(&app, move |app| {
        let Some(f) = app.auth.admin_file.clone() else {
            return Err(Error::NotFound("no first admin's password file".into()));
        };
        let path = f.display().to_string();
        let said = match std::fs::remove_file(&f) {
            Ok(()) => {
                app.auth
                    .audit(c.name(), "admin password file delete", "", &path);
                format!("Deleted {path}.")
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => "It was already gone.".into(),
            Err(e) => return Err(Error::Invalid(format!("{path}: {e}"))),
        };
        Ok((said, drawn(app, home)))
    })
    .await;
    match res {
        Ok((said, html)) => {
            let mut r = Html(html).into_response();
            super::plans::triggered(&mut r, json!({ "pkgpod-toast": said }));
            r
        }
        Err(e) => err_part(e),
    }
}
