// SPDX-License-Identifier: AGPL-3.0-only

//! Your account and tokens.

use super::*;

// ---- account ----

pub struct TokenRow {
    pub id: i64,
    pub name: String,
    /// What it is for, in words ([`super::people::token_for_words`]).
    pub repos: String,
    /// Read, Upload or Manage: the most it may do.
    pub role: String,
    pub expires: String,
    pub used: String,
}

#[derive(Template)]
#[template(path = "account.html")]
pub(crate) struct AccountPage {
    pub(crate) s: Shell,
    pub(crate) tokens: Vec<TokenRow>,
    /// Repositories a token can be limited to.
    pub(crate) repos: Vec<String>,
}

/// A token just made, shown once with a button to copy it.
#[derive(Template)]
#[template(path = "token_made.html")]
pub(crate) struct TokenMade {
    pub(crate) token: String,
}

pub(crate) fn token_rows(v: &Value) -> Vec<TokenRow> {
    v.as_array()
        .into_iter()
        .flatten()
        .map(|t| TokenRow {
            id: t["id"].as_i64().unwrap_or(0),
            name: s(&t["name"]),
            repos: super::people::token_for_words(&strs(&t["repos"])),
            role: can_words(Role::parse(&s(&t["role"])).ok()).into(),
            expires: match t["expires"].as_i64() {
                None => "never".into(),
                e => when(e),
            },
            used: match t["used"].as_i64() {
                None => "never".into(),
                u => when(u),
            },
        })
        .collect()
}

pub(crate) async fn account_page(st: St, v: Viewer) -> Response {
    let s = v.shell("account").await;
    page(s, account_page_of(st, v).await)
}

async fn account_page_of(State(app): St, v: Viewer) -> Result<Response> {
    let t = json_of(api::tokens(State(app.clone()), v.who(), Query(api::AllQ::default())).await)?;
    let list = json_of(api::repos(State(app), v.who()).await)?;
    Ok(render(&AccountPage {
        s: v.shell("account").await,
        tokens: token_rows(&t),
        repos: list
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| s(&r["name"]))
            .collect(),
    }))
}

pub(crate) async fn password(
    State(app): St,
    v: Viewer,
    addr: crate::auth::lockout::ClientAddr,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    if form_get(&form, "new") != form_get(&form, "again") {
        return msg(false, "The new passwords differ.");
    }
    let req = api::PasswordReq {
        old: form_get(&form, "old").to_string(),
        new: form_get(&form, "new").to_string(),
        revoke_tokens: form_get(&form, "revoke_tokens") == "on",
    };
    match api::my_password(State(app), v.who(), addr, Json(req)).await {
        Ok(_) => {
            let mut r = msg(true, "Password changed; log in again.");
            r.headers_mut()
                .insert("HX-Redirect", HeaderValue::from_static("/login"));
            r
        }
        Err(e) => err_part(e),
    }
}

pub(crate) async fn token_create(
    State(app): St,
    v: Viewer,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    // Ticked boxes, or names written out.
    let repos: Vec<String> = form
        .iter()
        .filter(|(k, _)| k == "repos")
        .flat_map(|(_, v)| v.split([',', ' ']))
        .filter(|x| !x.is_empty())
        .map(String::from)
        .collect();
    let req = api::TokenReq {
        name: form_get(&form, "name").to_string(),
        repos,
        role: match form_get(&form, "role") {
            "" => Role::Read,
            r => match Role::parse(r) {
                Ok(r) => r,
                Err(e) => return err_part(e),
            },
        },
        expires_days: form_get(&form, "expires_days").parse().ok(),
        login: false,
    };
    match api::token_create(State(app), v.who(), Json(req)).await {
        Ok((_, Json(t))) => render(&TokenMade {
            token: s(&t["token"]),
        }),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn token_delete(State(app): St, v: Viewer, Path(id): Path<i64>) -> Response {
    match api::token_delete(State(app), v.who(), Path(id)).await {
        // Nothing in place of its row: the row goes.
        Ok(_) => StatusCode::OK.into_response(),
        // Said under the tokens; the row stays.
        Err(e) => {
            let mut r = err_part(e);
            let h = r.headers_mut();
            h.insert("HX-Retarget", HeaderValue::from_static("#tokens-result"));
            h.insert("HX-Reswap", HeaderValue::from_static("innerHTML"));
            r
        }
    }
}
