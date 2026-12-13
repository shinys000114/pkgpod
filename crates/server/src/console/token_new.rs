// SPDX-License-Identifier: AGPL-3.0-only

//! Lane b (P10c): People's Make a token drawer: a token for a program
//! (read, upload or manage, and with Manage, where its maker may, one
//! that may also delete for good) or a master token for many hosts,
//! shown once; for a master, the command each host runs with it (the
//! console makes no host token).

use super::*;

#[derive(Template)]
#[template(path = "people_token_made.html")]
struct Made {
    token: String,
    master: bool,
    /// The server's address the host's command names: the console's,
    /// as set, else the one this request came to.
    url: String,
    /// For a master that names one Debian repository: its address and
    /// name, for apt's auth.conf.d file.
    apt: Option<(String, String)>,
}

/// A token made from the drawer's form: `kind` user or master, `role`,
/// `destroy` (with Manage alone), `repos` ticked, `expires_days`.
pub(crate) async fn token_make(
    State(app): St,
    v: Viewer,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let master = form_get(&form, "kind") == "master";
    let repos: Vec<String> = form
        .iter()
        .filter(|(k, _)| k == "repos")
        .map(|(_, v)| v.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect();
    // A master token reads; it never deletes. Without the script the
    // form sends what the drawer hid: not asked for.
    let role = match (master, form_get(&form, "role")) {
        (true, _) | (_, "") => Role::Read,
        (false, r) => match Role::parse(r) {
            Ok(r) => r,
            Err(e) => return err_part(e),
        },
    };
    // Lane p (P10e): the tick with another role is refused, as the
    // API refuses it (the drawer offers it with Manage alone).
    let destroy = !master && form_get(&form, "destroy") == "true";
    let req = api::TokenReq {
        name: form_get(&form, "name").trim().to_string(),
        repos,
        role,
        expires_days: form_get(&form, "expires_days").parse().ok(),
        login: false,
    };
    let extra = api::token_kinds::Extra { master, destroy };
    let c = v.caller.clone();
    let host = host_of(&headers);
    let own = crate::ops::cli_dl::base(&headers);
    let made = api::blocking(&app, move |app| {
        let actor = c.name().to_string();
        let (token, info) = app.make_token_with(&c, &actor, req, extra)?;
        let url = crate::ops::cli_dl::console_url(app).unwrap_or(own);
        let apt = match info.repos.as_slice() {
            [one] if master && !one.contains(':') => app
                .engine
                .repo(one)
                .ok()
                .filter(|r| r.format == "deb")
                .map(|r| (base_url(app, &r, &r.setting_list("urls"), &host), r.name)),
            _ => None,
        };
        Ok(Made {
            token,
            master,
            url,
            apt,
        })
    })
    .await;
    match made {
        Ok(m) => render(&m),
        Err(e) => err_part(e),
    }
}
