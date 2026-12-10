// SPDX-License-Identifier: AGPL-3.0-only

//! What a repository hands out beside grants, in the console: its
//! tokens, which read it alone (`/api/v1/repos/{repo}/tokens`), made,
//! listed and revoked by its admins under Who can use it, each shown
//! once when made; and share links to one of its files (`/api/v1/repos/
//! {repo}/share`), made by its writers from a file's row (Browse, a
//! package's Files) and shown once, listed and revoked by its admins.

use super::*;

/// A repository token, a row of its admins' list.
pub struct RepoTokenRow {
    pub id: i64,
    pub name: String,
    pub made: String,
    pub expires: String,
    pub used: String,
}

/// A share link, a row of its repository admins' list.
pub struct ShareRow {
    pub id: i64,
    pub path: String,
    pub note: String,
    /// Who made it and when.
    pub by: String,
    /// When it stops working, or that it has; and its downloads.
    pub until: String,
    pub uses: String,
    pub works: bool,
}

impl ShareRow {
    /// What its Revoke… sends: the file it shares, named in the toast.
    pub fn what(&self) -> String {
        json!({ "what": self.path }).to_string()
    }
}

/// When something that expires at `t` (none: never) does, from `now`.
fn expiry(t: Option<i64>, now: i64) -> String {
    match t {
        None => "never expires".into(),
        Some(t) if t <= now => "expired".into(),
        Some(t) => format!("expires {}", until(t, now)),
    }
}

/// The tokens of repository `repo`, the oldest first. Blocking.
pub(crate) fn repo_token_rows(app: &App, repo: &str) -> Vec<RepoTokenRow> {
    let now = pkgpod_base::now();
    app.auth
        .repo_tokens(repo)
        .unwrap_or_default()
        .into_iter()
        .map(|t| RepoTokenRow {
            id: t.id,
            name: t.name,
            made: since(t.created, now),
            expires: expiry(t.expires, now),
            used: t
                .used
                .map(|u| format!("used {}", since(u, now)))
                .unwrap_or_else(|| "never used".into()),
        })
        .collect()
}

/// The share links of repository `r`, the newest first: those that
/// work still, then the others (expired, used up). Blocking.
pub(crate) fn share_rows(app: &App, r: &pkgpod_engine::RepoInfo) -> Vec<ShareRow> {
    let now = pkgpod_base::now();
    type Row = (i64, String, i64, Option<i64>, i64, String, i64, String);
    let rows: Vec<Row> = app
        .db
        .read(|c| {
            let mut st = c.prepare_cached(
                "SELECT id, path, expires, max_uses, uses, actor, created, note
                 FROM share_links WHERE repo = ?1 ORDER BY id DESC",
            )?;
            st.query_map([r.id], |x| {
                Ok((
                    x.get(0)?,
                    x.get(1)?,
                    x.get(2)?,
                    x.get(3)?,
                    x.get(4)?,
                    x.get(5)?,
                    x.get(6)?,
                    x.get(7)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<Row>>>()
        })
        .unwrap_or_default();
    let mut out: Vec<ShareRow> = rows
        .into_iter()
        .map(|(id, path, expires, max, uses, actor, created, note)| {
            let used_up = max.is_some_and(|m| uses >= m);
            ShareRow {
                id,
                path,
                note,
                by: format!("{actor}, {}", since(created, now)),
                until: match used_up {
                    true => "used up".into(),
                    false => expiry(Some(expires), now),
                },
                uses: match max {
                    Some(m) => format!("{uses} of {m} downloads"),
                    None => plural(uses as usize, "download"),
                },
                works: expires > now && !used_up,
            }
        })
        .collect();
    out.sort_by_key(|x| !x.works);
    out
}

/// The JSON a Share… button fills its modal with: the link's path (in
/// the served tree, `@<n>/` before it for version n) and what it is in
/// words.
pub(crate) fn share_fill(path: &str, what: &str) -> String {
    states::fill(&[("path", path), ("what", what)])
}

/// A repository token made (its admins): `name`, working for
/// `expires_days` days (empty: until revoked). Who can use it is drawn
/// again with the token in it, shown once.
pub(crate) async fn repo_token_new(
    State(app): St,
    v: Viewer,
    headers: HeaderMap,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let days = form_get(&form, "expires_days").trim();
    let expires_in = match days {
        "" => None,
        d => match d.parse::<i64>() {
            Ok(n) if n > 0 => Some(n * 86_400),
            _ => return err_part(Error::field("expires_days", "a number of days")),
        },
    };
    let q = json!({ "name": form_get(&form, "name").trim(), "expires_in": expires_in });
    let q = match serde_json::from_value(q) {
        Ok(q) => q,
        Err(e) => return err_part(Error::Invalid(e.to_string())),
    };
    let made = api::repo_tokens::repo_token_create(
        State(app.clone()),
        v.who(),
        Path(repo.clone()),
        Json(q),
    );
    match made.await {
        Ok((_, Json(out))) => {
            let made = Made {
                name: s(&out["info"]["name"]),
                token: s(&out["token"]),
            };
            access_drawn(app, v, headers, repo, Some(made), Value::Null).await
        }
        Err(e) => err_part(e),
    }
}

/// A repository token revoked (its admins): Who can use it drawn again,
/// a toast saying so.
pub(crate) async fn repo_token_drop(
    State(app): St,
    v: Viewer,
    headers: HeaderMap,
    Path((repo, id)): Path<(String, i64)>,
) -> Response {
    let name = app
        .auth
        .repo_tokens(&repo)
        .unwrap_or_default()
        .into_iter()
        .find(|t| t.id == id)
        .map(|t| t.name)
        .unwrap_or_else(|| format!("{id}"));
    let gone =
        api::repo_tokens::repo_token_revoke(State(app.clone()), v.who(), Path((repo.clone(), id)));
    match gone.await {
        Ok(_) => {
            let toast = json!({ "text": format!("Revoked the token {name}.") });
            access_drawn(app, v, headers, repo, None, toast).await
        }
        Err(e) => err_part(e),
    }
}

/// A token just made, to show once.
pub struct Made {
    pub name: String,
    pub token: String,
}

/// Who can use `repo` drawn again where it is (its admins), with
/// token `made` shown once, `toast` (null: none) said.
async fn access_drawn(
    app: Arc<App>,
    v: Viewer,
    headers: HeaderMap,
    repo: String,
    made: Option<Made>,
    toast: Value,
) -> Response {
    let console = crate::ops::cli_dl::console_base(&app, &headers);
    let (app2, c) = (app.clone(), v.caller.clone());
    let drawn = api::blocking(&app, move |_| {
        let r = app2.repo_for(&c, &repo, Role::Admin)?;
        let mut p = access_view(&app2, &c, &r, &console);
        p.token_made = made;
        Ok(render(&p))
    })
    .await;
    let mut r = match drawn {
        Ok(r) => r,
        // No longer its admin, or it is gone: the page again.
        Err(_) => return refresh(),
    };
    let h = r.headers_mut();
    h.insert("HX-Retarget", HeaderValue::from_static("#s-access"));
    h.insert("HX-Reswap", HeaderValue::from_static("outerHTML"));
    h.insert("HX-Reselect", HeaderValue::from_static("#s-access"));
    if !toast.is_null() {
        triggered(&mut r, json!({ "pkgpod-toast": toast }));
    }
    r
}

#[derive(Template)]
#[template(path = "share_made.html")]
struct ShareMade {
    what: String,
    url: String,
    until: String,
    uses: String,
}

/// Share… (a repository's writers): a link to the file at `path`,
/// working for `expires_in` seconds and `max_uses` downloads (empty:
/// any), with `note`; shown once, in the modal.
pub(crate) async fn share_new(
    State(app): St,
    v: Viewer,
    headers: HeaderMap,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let int = |k: &str| -> std::result::Result<Option<i64>, Error> {
        match form_get(&form, k).trim() {
            "" => Ok(None),
            x => x
                .parse()
                .map(Some)
                .map_err(|_| Error::field(k, "a whole number")),
        }
    };
    let (expires_in, max_uses) = match (int("expires_in"), int("max_uses")) {
        (Ok(e), Ok(m)) => (e, m),
        (Err(e), _) | (_, Err(e)) => return err_part(e),
    };
    let q = json!({
        "path": form_get(&form, "path"),
        "expires_in": expires_in,
        "max_uses": max_uses,
        "note": form_get(&form, "note"),
    });
    let q = match serde_json::from_value(q) {
        Ok(q) => q,
        Err(e) => return err_part(Error::Invalid(e.to_string())),
    };
    match api::share::share_create(State(app), v.who(), Path(repo), headers, Json(q)).await {
        Ok((_, Json(out))) => {
            let what = match form_get(&form, "what") {
                "" => s(&out["path"]),
                w => w.to_string(),
            };
            render(&ShareMade {
                what,
                url: s(&out["url"]),
                until: when(out["expires"].as_i64()),
                uses: match out["max_uses"].as_i64() {
                    Some(1) => "1 download".into(),
                    Some(n) => format!("{n} downloads"),
                    None => "as many downloads as asked for".into(),
                },
            })
        }
        Err(e) => err_part(e),
    }
}

/// A share link revoked: Who can use it drawn again (where its admins
/// list them), a toast saying so (`what`: the file it shared).
pub(crate) async fn share_drop(
    State(app): St,
    v: Viewer,
    headers: HeaderMap,
    Path((repo, id)): Path<(String, i64)>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let what = match form_get(&form, "what").trim() {
        "" => format!("link {id}"),
        w => format!("link to {w}"),
    };
    let gone = api::share::share_revoke(State(app.clone()), v.who(), Path((repo.clone(), id)));
    match gone.await {
        Ok(_) => {
            let toast = json!({ "text": format!("Revoked the {what}.") });
            access_drawn(app, v, headers, repo, None, toast).await
        }
        Err(e) => err_part(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// When a token or a link stops working, in words.
    #[test]
    fn console_expiry_words() {
        assert_eq!(expiry(None, 100), "never expires");
        assert_eq!(expiry(Some(100), 100), "expired");
        assert_eq!(expiry(Some(100 + 3 * 86_400), 100), "expires in 3 days");
        let v: Value = serde_json::from_str(&share_fill("@3/a.txt", "a.txt")).unwrap();
        assert_eq!(
            (v["path"].as_str(), v["what"].as_str()),
            (Some("@3/a.txt"), Some("a.txt"))
        );
    }
}
