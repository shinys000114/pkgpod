// SPDX-License-Identifier: AGPL-3.0-only

//! A device's login approved or denied (`/device`,
//! [`crate::auth::device`]): the code the device shows is typed here
//! (or comes in the link it prints), what asks is shown (its name, the
//! address and time it asked from), and the person signed in approves
//! it, which gives the device a login token of theirs, or denies it.

use axum::http::request::Parts;

use super::*;

#[derive(Template)]
#[template(path = "device.html")]
struct DevicePage {
    s: Shell,
    /// The code typed, as typed (empty: none yet).
    code: String,
    /// The device login waiting for it, if one does.
    asked: Option<AskedRow>,
}

struct AskedRow {
    code: String,
    name: String,
    addr: String,
    asked: String,
    ends: String,
}

/// Where device logins are on: the page to type a code at, or what
/// waits for the code typed. To log in first, then back here.
pub(crate) async fn device_page(
    State(app): St,
    p: Parts,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let on = {
        let app = app.clone();
        tokio::task::spawn_blocking(move || api::device::device_page(&app)).await
    };
    let v = match Viewer::of_session(&p, &app) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    // Off, or with no address to give: said so, logged in or not.
    let off = match on {
        Ok(Ok(_)) => None,
        Ok(Err(e)) => Some(e),
        Err(_) => Some(Error::Invalid(panicked())),
    };
    if let Some(e) = off {
        let s = match &v {
            Some(v) => v.shell("account").await,
            None => Shell::anon(),
        };
        return page_err(s, e);
    }
    let Some(v) = v else {
        return ToLoginNext(login_href(&p)).into_response();
    };
    let s = v.shell("account").await;
    let code = q
        .get("code")
        .map(|c| c.trim().to_string())
        .unwrap_or_default();
    let asked = if code.is_empty() {
        None
    } else {
        let (app, c) = (app.clone(), code.clone());
        tokio::task::spawn_blocking(move || app.auth.device_asked(&c))
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
    };
    let asked = asked.map(|a| AskedRow {
        code: a.user_code,
        name: a.name,
        addr: a.addr.unwrap_or_else(|| "not known".into()),
        asked: when(Some(a.created)),
        ends: when(Some(a.expires)),
    });
    render(&DevicePage { s, code, asked })
}

/// The device login waiting for the code posted approved (`decision`
/// approve) or denied, as the viewer; audited.
pub(crate) async fn device_decide(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let code = form_get(&form, "code").to_string();
    let approve = match form_get(&form, "decision") {
        "approve" => true,
        "deny" => false,
        _ => return msg(false, "Approve or deny it."),
    };
    let Some(user) = v.caller.user.clone() else {
        return err_part(Error::Unauthorized);
    };
    let done = tokio::task::spawn_blocking(move || {
        api::device::device_page(&app)?;
        let asked = app.auth.device_decide(&code, &user, approve)?;
        let (action, detail) = if approve {
            (
                "device approve",
                format!("{} ({})", asked.name, asked.user_code),
            )
        } else {
            (
                "device deny",
                format!("{} ({})", asked.name, asked.user_code),
            )
        };
        app.auth.audit(&user.name, action, &user.name, &detail);
        Ok::<_, Error>(asked)
    })
    .await;
    match done {
        Ok(Ok(a)) if approve => msg(
            true,
            format!(
                "Approved: the device {} gets a login token of yours (role write, 90 days) \
                 at its next ask. Delete it on your Account page.",
                a.name
            ),
        ),
        Ok(Ok(a)) => msg(
            true,
            format!("Denied: the device {} gets no token.", a.name),
        ),
        Ok(Err(e)) => err_part(e),
        Err(_) => msg(false, panicked()),
    }
}
