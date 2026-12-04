// SPDX-License-Identifier: AGPL-3.0-only

//! A repository's settings and access.

use pkgpod_proto::Visibility;

use super::*;

// ---- settings and rights ----

pub struct GrantRow {
    pub subject: String,
    pub role: String,
}

#[derive(Template)]
#[template(path = "cache.html")]
pub(crate) struct CachePart {
    pub(crate) repo: String,
    /// A path as the format's clients ask for one, for the prefetch box
    /// (none: the format's proxy cannot prefetch, an image's).
    pub(crate) example: &'static str,
    pub(crate) q: String,
    pub(crate) can_write: bool,
    pub(crate) total: String,
    pub(crate) rows: Vec<CacheLine>,
    pub(crate) note: String,
}

pub(crate) struct CacheLine {
    pub(crate) path: String,
    pub(crate) kind: String,
    pub(crate) size: String,
    pub(crate) used: String,
    pub(crate) pinned: bool,
}

#[derive(Deserialize, Default)]
pub(crate) struct CacheQ {
    #[serde(default)]
    pub(crate) q: String,
}

pub(crate) async fn cache_part(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Query(q): Query<CacheQ>,
) -> Response {
    cache_view(&app, &v, repo, q.q, String::new())
}

pub(crate) fn cache_view(app: &App, v: &Viewer, repo: String, q: String, note: String) -> Response {
    let r = match app.repo_for(&v.caller, &repo, Role::Read) {
        Ok(r) => r,
        Err(e) => return err_part(e),
    };
    let (files, _) = app.engine.cache_size(&repo).unwrap_or_default();
    let rows = app
        .engine
        .cache_list(&repo, &q, 500)
        .unwrap_or_default()
        .into_iter()
        .map(|c| CacheLine {
            kind: format!("{:?}", c.kind).to_lowercase(),
            size: crate::serving::human(c.size),
            used: when(Some(c.used)),
            pinned: c.pinned,
            path: c.path,
        })
        .collect();
    render(&CachePart {
        example: match r.format.as_str() {
            "go" => "example.com/mod/@v/v1.2.3.zip",
            "npm" => "lodash/-/lodash-4.17.21.tgz",
            "pypi" => "simple/requests/",
            "cargo" => "api/v1/crates/serde/1.0.0/download",
            "maven" => "org/example/lib/1.0/lib-1.0.jar",
            "oci" => "",
            _ => "images/latest/disk.qcow2",
        },
        can_write: crate::serving::role(app, &v.caller, &r) >= Some(Role::Write),
        total: crate::serving::human(files),
        repo,
        q,
        rows,
        note,
    })
}

pub(crate) async fn cache_change(
    State(app): St,
    v: Viewer,
    Path((repo, action)): Path<(String, String)>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let paths: Vec<String> = form
        .iter()
        .filter(|(k, _)| k == "path")
        .flat_map(|(_, p)| p.lines().map(|l| l.trim().to_string()).collect::<Vec<_>>())
        .filter(|p| !p.is_empty())
        .collect();
    let res = api::cache_change(
        State(app.clone()),
        v.who(),
        Path((repo.clone(), action.clone())),
        Json(api::CacheReq { paths }),
    )
    .await;
    let note = match res {
        Ok(Json(r)) => match r.as_array() {
            Some(a) => a
                .iter()
                .map(|x| format!("{}: {}", s(&x["path"]), s(&x["state"])))
                .collect::<Vec<_>>()
                .join("; "),
            None => format!("{action}: {} changed", s(&r["changed"])),
        },
        // Said in the card, which the answer replaces: one line in its
        // place would leave no list and no form to try again.
        Err(e) => told(e),
    };
    cache_view(&app, &v, repo, String::new(), note)
}

#[derive(Template)]
#[template(path = "members.html")]
pub(crate) struct MembersPart {
    pub(crate) repo: String,
    /// The members the viewer may see, in order.
    pub(crate) rows: Vec<MemberRow>,
    /// How many others there are, in words (empty: none).
    pub(crate) hidden: String,
    pub(crate) can_admin: bool,
}

pub(crate) struct MemberRow {
    pub(crate) name: String,
    pub(crate) kind: String,
    /// Its own visibility: public, internal or private ("" for one not
    /// there).
    pub(crate) visibility: &'static str,
    /// The viewer may open it (else it is read through the group only).
    pub(crate) readable: bool,
}

pub(crate) async fn members_part(State(app): St, v: Viewer, Path(repo): Path<String>) -> Response {
    let r = match app.repo_for(&v.caller, &repo, Role::Read) {
        Ok(r) => r,
        Err(e) => return err_part(e),
    };
    // Named as far as the viewer may see them, the rest counted.
    let (shown, hidden) = crate::serving::group::shown_members(&app, &v.caller, &r);
    let rows: Vec<MemberRow> = shown
        .into_iter()
        .map(|m| {
            let info = app.engine.repo(&m).ok();
            MemberRow {
                kind: info
                    .as_ref()
                    .map_or("missing", |i| i.kind.as_str())
                    .to_string(),
                readable: info
                    .as_ref()
                    .is_some_and(|i| crate::serving::role(&app, &v.caller, i).is_some()),
                visibility: info
                    .as_ref()
                    .map_or("", |i| pkgpod_proto::Visibility::of(i).as_str()),
                name: m,
            }
        })
        .collect();
    let s = if hidden == 1 { "" } else { "s" };
    let hidden = match hidden {
        0 => String::new(),
        n if rows.is_empty() => format!("{n} member{s}, not named here"),
        n => format!("And {n} other member{s}, not named here"),
    };
    render(&MembersPart {
        can_admin: crate::serving::role(&app, &v.caller, &r) == Some(Role::Admin),
        repo,
        rows,
        hidden,
    })
}

#[derive(Template)]
#[template(path = "badges.html")]
pub(crate) struct BadgesPart {
    pub(crate) repo: String,
    pub(crate) public: bool,
    pub(crate) can_admin: bool,
    pub(crate) has_token: bool,
    /// The addresses can be shown (public, or with the token).
    pub(crate) shown: bool,
    pub(crate) badges: Vec<BadgeRow>,
    /// The scheme and host the badges are served at.
    pub(crate) root: String,
    /// Why a token change failed.
    pub(crate) error: String,
}

pub(crate) struct BadgeRow {
    pub(crate) kind: String,
    pub(crate) url: String,
    pub(crate) markdown: String,
}

pub(crate) async fn badges_part(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    headers: HeaderMap,
) -> Response {
    badges_view(&app, &v, repo, &headers, String::new())
}

/// The badges card, saying `error` when a token change failed: the
/// answer replaces the card, and one line in its place would leave no
/// buttons to try again.
fn badges_view(
    app: &App,
    v: &Viewer,
    repo: String,
    headers: &HeaderMap,
    error: String,
) -> Response {
    let r = match app.repo_for(&v.caller, &repo, Role::Read) {
        Ok(r) => r,
        Err(e) => return err_part(e),
    };
    let public = crate::serving::visibility(app, &r).is_public();
    let can_admin = crate::serving::role(app, &v.caller, &r) == Some(Role::Admin);
    // A private or internal repository's badge token is its admins' (as
    // in the API):
    // it shows the badges to anyone who has it.
    let token = if public || !can_admin {
        None
    } else {
        crate::serving::badge::token(app, &repo).ok().flatten()
    };
    // The serving address's scheme and host.
    let urls = strs(&r.settings["urls"]);
    let base = base_url(app, &r, &urls, &host_of(headers));
    let root = match base.split_once("://") {
        Some((s, rest)) => format!("{s}://{}", rest.split('/').next().unwrap_or("")),
        None => base.clone(),
    };
    let package = app
        .engine
        .search("", Some(&repo), 1)
        .ok()
        .and_then(|f| f.into_iter().next())
        .map(|f| f.name);
    let mut badges = Vec::new();
    for kind in crate::serving::badge::KINDS {
        let mut q: Vec<String> = Vec::new();
        if *kind == "version" {
            match &package {
                Some(p) => q.push(format!("package={}", crate::serving::percent_encode(p))),
                None => continue,
            }
        }
        if let Some(t) = &token {
            q.push(format!("token={t}"));
        }
        let url = format!(
            "{root}/{}/{}/{kind}.svg{}{}",
            crate::serving::badge::PREFIX.join("/"),
            crate::serving::percent_encode(&repo),
            if q.is_empty() { "" } else { "?" },
            q.join("&")
        );
        badges.push(BadgeRow {
            kind: kind.to_string(),
            markdown: format!("![{kind}]({url})"),
            url,
        });
    }
    render(&BadgesPart {
        shown: public || token.is_some(),
        has_token: token.is_some(),
        repo,
        public,
        can_admin,
        badges,
        root,
        error,
    })
}

pub(crate) async fn badge_token_new(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    headers: HeaderMap,
) -> Response {
    let error = match api::badge_token_new(State(app.clone()), v.who(), Path(repo.clone())).await {
        Ok(_) => String::new(),
        Err(e) => told(e),
    };
    badges_view(&app, &v, repo, &headers, error)
}

pub(crate) async fn badge_token_drop(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    headers: HeaderMap,
) -> Response {
    let error = match api::badge_token_drop(State(app.clone()), v.who(), Path(repo.clone())).await {
        Ok(_) => String::new(),
        Err(e) => told(e),
    };
    badges_view(&app, &v, repo, &headers, error)
}

/// A part of a repository's settings form, under a heading.
pub struct FieldGroup {
    pub title: String,
    pub fields: Vec<FormField>,
}

/// The settings fields by what they are about: the repository, its
/// versions and cleanup, a proxy's cache, then the format's own.
pub(crate) fn field_groups(
    format_title: &str,
    kind: Kind,
    fields: Vec<FormField>,
) -> Vec<FieldGroup> {
    let general = |n: &str| {
        matches!(
            n,
            "description" | "urls" | "visibility" | "upstream" | "fallbacks" | "members" | "source"
        )
    };
    let keeping = |n: &str| n.starts_with("keep_") || n.starts_with("cleanup_");
    let cache = |n: &str| {
        kind == Kind::Proxy && matches!(n, "metadata_minutes" | "max_mib" | "include" | "exclude")
    };
    let mut g: Vec<FieldGroup> = vec![
        FieldGroup {
            title: "Repository".into(),
            fields: vec![],
        },
        FieldGroup {
            title: "Versions and cleanup".into(),
            fields: vec![],
        },
        FieldGroup {
            title: "Cache".into(),
            fields: vec![],
        },
        FieldGroup {
            title: match kind {
                Kind::Mirror => format!("{format_title} mirror"),
                Kind::Proxy => format!("{format_title} proxy"),
                Kind::Group => format!("{format_title} group"),
                _ => format_title.to_string(),
            },
            fields: vec![],
        },
    ];
    for f in fields {
        let i = if general(&f.name) {
            0
        } else if keeping(&f.name) {
            1
        } else if cache(&f.name) {
            2
        } else {
            3
        };
        g[i].fields.push(f);
    }
    g.retain(|x| !x.fields.is_empty());
    g
}

#[derive(Template)]
#[template(path = "settings.html")]
pub(crate) struct SettingsPart {
    pub(crate) repo: String,
    pub(crate) groups: Vec<FieldGroup>,
    pub(crate) can_admin: bool,
    pub(crate) server_admin: bool,
    /// Cleanup rules apply, and the viewer may preview them.
    pub(crate) cleanup: bool,
    /// It has versions: Republish makes a new one.
    pub(crate) versioned: bool,
    /// A mirror (its received files can go with it), a proxy (its cache
    /// goes with it).
    pub(crate) mirror: bool,
    pub(crate) proxy: bool,
}

/// A repository's settings: one form, its fields by what they are about.
pub(crate) async fn settings_part(State(app): St, v: Viewer, Path(repo): Path<String>) -> Response {
    let r = match app.repo_for(&v.caller, &repo, Role::Read) {
        Ok(r) => r,
        Err(e) => return err_part(e),
    };
    let role = crate::serving::role(&app, &v.caller, &r);
    let can_admin = role == Some(Role::Admin);
    // A group's members as far as the viewer may see them (its admins,
    // who save the form, see them all).
    let mut settings = r.settings.clone();
    if r.kind == Kind::Group {
        let (shown, _) = crate::serving::group::shown_members(&app, &v.caller, &r);
        settings["members"] = json!(shown);
        // What it reserves, blocks and releases, to the others only
        // that it is set.
        if !can_admin {
            for key in crate::serving::group::NAME_RULES {
                let n = settings
                    .get(key)
                    .map_or(0, crate::serving::group::name_rules_count);
                let what = if key == "release" { "name" } else { "pattern" };
                let s = if n == 1 { "" } else { "s" };
                settings[key] = match n {
                    0 => json!(""),
                    n => json!(format!(
                        "{n} {what}{s}, shown to the admins of the group only"
                    )),
                };
            }
        }
    }
    // The dists dependencies are taken from, of repositories the viewer
    // may read (a save keeps the others as they are).
    let from = r.setting_list("deps_from");
    if !from.is_empty() {
        let shown: Vec<&String> = from
            .iter()
            .filter(|e| api::reads_repo(&app, &v.caller, e.split('/').next().unwrap_or(e)))
            .collect();
        settings["deps_from"] = json!(shown);
    }
    // Where a proxy or a mirror fetches from, only to who sees it (its
    // admins, who save the form, do): for the others no such field.
    let hidden = match crate::serving::sees_upstream(&app, &v.caller, &r) {
        true => &[][..],
        false => crate::serving::fetched_settings(r.kind),
    };
    let mut all = app.engine.fields(&r.format, r.kind).unwrap_or_default();
    all.retain(|f| !hidden.contains(&f.name));
    let fields = form_fields(&all, &settings, "settings", &settings_hints(&app));
    let title = app
        .engine
        .format(&r.format)
        .map(|f| f.title().to_string())
        .unwrap_or_else(|_| r.format.clone());
    render(&SettingsPart {
        cleanup: crate::jobs::cleanup::supported(&app, &r) && role >= Some(Role::Write),
        groups: field_groups(&title, r.kind, fields),
        can_admin,
        server_admin: v.caller.is_admin(),
        versioned: r.kind.versioned(),
        mirror: r.kind == Kind::Mirror,
        proxy: r.kind == Kind::Proxy,
        repo,
    })
}

#[derive(Template)]
#[template(path = "access.html")]
pub(crate) struct AccessPart {
    pub(crate) repo: String,
    pub(crate) grants: Vec<GrantRow>,
    pub(crate) can_admin: bool,
    pub(crate) server_admin: bool,
    pub(crate) users: Vec<String>,
    pub(crate) teams: Vec<String>,
    /// Who may do what here, as enforced, and why.
    pub(crate) access: Vec<AccessRow>,
    /// Who may read it, as enforced: public, internal or private.
    pub(crate) visibility: &'static str,
    /// Server admins: the webhooks and trust rules for this repository.
    pub(crate) hooks: Vec<HookRow>,
    pub(crate) trust: Vec<TrustRow>,
    pub(crate) trust_users: Vec<String>,
    pub(crate) repo_names: Vec<String>,
    pub(crate) fixed_repo: String,
    pub(crate) as_user: bool,
    pub(crate) ci_example: String,
    pub(crate) trust_prefill: String,
    pub(crate) hook_prefill: String,
}

pub struct AccessRow {
    pub user: String,
    pub role: String,
    pub from: String,
}

/// Each user's role on `repo`, of effective visibility `vis`, as
/// `Auth::role` gives it (what is enforced), with the grants it comes
/// from.
pub(crate) fn access_rows(app: &App, repo: &str, vis: Visibility) -> Vec<AccessRow> {
    let grants: Vec<crate::auth::Grant> = app
        .auth
        .grants(Some(repo))
        .unwrap_or_default()
        .into_iter()
        .chain(app.auth.grants(Some("*")).unwrap_or_default())
        .collect();
    let teams = app.auth.teams().unwrap_or_default();
    let mut out = Vec::new();
    for u in app.auth.users().unwrap_or_default() {
        if u.disabled {
            continue;
        }
        let caller = Caller {
            user: Some(u.clone()),
            scope: None,
        };
        let Some(role) = app.auth.role(&caller, repo, vis) else {
            continue;
        };
        let mut from: Vec<String> = Vec::new();
        if u.admin {
            from.push("server admin".into());
        }
        for g in &grants {
            let on = if g.repo == "*" { "on *" } else { "here" };
            if g.subject == format!("user:{}", u.name) {
                from.push(format!("{} {on}", g.role.as_str()));
            } else if let Some(t) = g.subject.strip_prefix("team:")
                && teams
                    .iter()
                    .any(|x| x.name == t && x.members.contains(&u.name))
            {
                from.push(format!("{} {on}, team {t}", g.role.as_str()));
            }
        }
        if from.is_empty() && vis != Visibility::Private {
            from.push(vis.as_str().into());
        }
        out.push(AccessRow {
            user: u.name,
            role: role.as_str().to_string(),
            from: from.join("; "),
        });
    }
    out
}

/// Who may do what with a repository: rights, who has access, trusted
/// publishing and webhooks (its admins; webhooks server admins).
pub(crate) async fn access_part(
    State(app): St,
    v: Viewer,
    headers: HeaderMap,
    Path(repo): Path<String>,
) -> Response {
    let r = match app.repo_for(&v.caller, &repo, Role::Admin) {
        Ok(r) => r,
        Err(e) => return err_part(e),
    };
    let can_admin = true;
    let grants = if can_admin {
        app.auth
            .grants(Some(&repo))
            .unwrap_or_default()
            .into_iter()
            .map(|g| GrantRow {
                subject: g.subject,
                role: g.role.as_str().into(),
            })
            .collect()
    } else {
        vec![]
    };
    let (users, teams) = if can_admin {
        (
            // Server admins may do everything: no grant for them.
            app.auth
                .users()
                .unwrap_or_default()
                .into_iter()
                .filter(|u| !u.admin)
                .map(|u| u.name)
                .collect(),
            app.auth
                .teams()
                .unwrap_or_default()
                .into_iter()
                .map(|t| t.name)
                .collect(),
        )
    } else {
        (vec![], vec![])
    };
    let vis = crate::serving::visibility(&app, &r);
    let server_admin = v.caller.is_admin();
    let hooks = if server_admin {
        hook_rows(&app, Some(&repo)).unwrap_or_default()
    } else {
        Vec::new()
    };
    // Trust rules: for this repository's admins too (those without a
    // user, for repositories they admin, are theirs to change), naming
    // the repositories they may read.
    let trust = if can_admin {
        let mut rows = trust_rows(&app, &v.caller, Some(&repo)).unwrap_or_default();
        if !server_admin {
            let all = crate::auth::oidc::rules(&app).unwrap_or_default();
            for row in &mut rows {
                row.can_change = row.publisher
                    && all
                        .iter()
                        .find(|r| r.name == row.name)
                        .is_some_and(|r| api::admins_all(&app, &v.caller, &r.repos));
            }
        }
        rows
    } else {
        Vec::new()
    };
    let trust_users = if server_admin {
        app.auth
            .users()
            .unwrap_or_default()
            .into_iter()
            .map(|u| u.name)
            .collect()
    } else {
        Vec::new()
    };
    render(&AccessPart {
        hooks,
        trust,
        trust_users,
        repo_names: Vec::new(),
        fixed_repo: repo.clone(),
        as_user: server_admin,
        ci_example: ci_example(
            &app,
            &crate::ops::cli_dl::console_base(&app, &headers),
            Some(&r),
        ),
        trust_prefill: String::new(),
        hook_prefill: String::new(),
        access: if can_admin {
            access_rows(&app, &repo, vis)
        } else {
            Vec::new()
        },
        visibility: vis.as_str(),
        repo,
        grants,
        can_admin,
        server_admin: v.caller.is_admin(),
        users,
        teams,
    })
}

pub(crate) async fn settings_save(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let seq = |app: &App| {
        app.engine
            .repo(&repo)
            .and_then(|r| app.engine.current(&r))
            .ok()
            .flatten()
            .map(|v| v.seq)
    };
    // The right first, as the API checks it: a repository's settings and
    // how its form reads are for its admins, so one there is not, one the
    // caller may not see and one it may not change are answered as the
    // API answers them, whatever the form holds.
    let r = match app.repo_for(&v.caller, &repo, Role::Admin) {
        Ok(r) => r,
        Err(e) => return err_part(e),
    };
    let before = seq(&app);
    let fields = match app.engine.fields(&r.format, r.kind) {
        Ok(f) => f,
        Err(e) => return err_part(e.into()),
    };
    let settings = match form_json(&fields, &form) {
        Ok(s) => s,
        Err(e) => return err_part(e),
    };
    match api::repo_patch(
        State(app.clone()),
        v.who(),
        Path(repo.clone()),
        Json(api::PatchReq {
            settings,
            trust_address: false,
            release: false,
        }),
    )
    .await
    {
        // A new version only when what is published changed.
        Ok(_) => match seq(&app) {
            Some(n) if Some(n) != before => msg(
                true,
                format!("Saved. What is published changed: version {n}."),
            ),
            _ => msg(true, "Saved."),
        },
        Err(e) => err_part(e),
    }
}

pub(crate) async fn grant(
    State(app): St,
    v: Viewer,
    headers: HeaderMap,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let req = api::GrantReq {
        subject: form_get(&form, "subject").to_string(),
        role: form_get(&form, "role").to_string(),
    };
    match api::grant(State(app.clone()), v.who(), Path(repo.clone()), Json(req)).await {
        Ok(_) => to_tab(access_part(State(app), v, headers, Path(repo)).await),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn revoke(
    State(app): St,
    v: Viewer,
    headers: HeaderMap,
    Path((repo, subject)): Path<(String, String)>,
) -> Response {
    match api::revoke(State(app.clone()), v.who(), Path((repo.clone(), subject))).await {
        Ok(_) => to_tab(access_part(State(app), v, headers, Path(repo)).await),
        Err(e) => err_part(e),
    }
}

pub(crate) async fn repo_delete(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    if form_get(&form, "confirm") != repo {
        return msg(false, "Type the repository's name to delete it.");
    }
    let q = api::DeleteQ {
        remove_tree: (form_get(&form, "remove_tree") == "on").then(|| "1".into()),
        release: None,
    };
    match api::repo_delete(State(app), v.who(), Path(repo), Query(q)).await {
        Ok(_) => {
            let mut r = msg(true, "deleted");
            r.headers_mut()
                .insert("HX-Redirect", HeaderValue::from_static("/repos"));
            r
        }
        Err(e) => err_part(e),
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use tower::ServiceExt;

    use super::*;
    use crate::registry::probe;

    /// What the console answers to a settings save of `repo` with the
    /// urlencoded `form`, in the session `sid` (whose CSRF token is
    /// `csrf`).
    async fn save(app: &Arc<App>, sid: &str, csrf: &str, repo: &str, form: &str) -> String {
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/c/r/{repo}/settings"))
            .header(header::HOST, "localhost")
            .header(header::COOKIE, format!("{}={sid}", api::SESSION_COOKIE))
            .header("x-csrf-token", csrf)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form.to_string()))
            .unwrap();
        let resp = crate::web::router(app.clone()).oneshot(req).await.unwrap();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
        String::from_utf8(body.unwrap().to_vec()).unwrap()
    }

    /// The console's settings save checks the caller's right before it
    /// reads the form, as the API's change does: a caller who may not
    /// administer a repository, or may not see it, is answered with the
    /// API's refusal even when a JSON setting does not parse; only its
    /// admin is told the value is not JSON.
    #[tokio::test(flavor = "multi_thread")]
    async fn console_settings_save_checks_the_right_before_the_form() {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        for name in ["hidden", "seen", "mine"] {
            let n = pkgpod_engine::NewRepo {
                name: name.into(),
                format: probe::ID.into(),
                kind: Kind::Hosted,
                storage: None,
                settings: json!({}),
            };
            app.engine.create_repo(n, "test").unwrap();
        }
        let u = app.auth.create_user("u", "u-password", false).unwrap();
        app.auth.grant("seen", "user:u", Role::Read).unwrap();
        app.auth.grant("mine", "user:u", Role::Admin).unwrap();
        let (sid, csrf) = app.auth.create_session(&u).unwrap();
        // The API's answer to u's change of `repo`'s settings.
        let patch = |repo: &str| {
            let caller = Caller {
                user: Some(u.clone()),
                scope: None,
            };
            api::repo_patch(
                State(app.clone()),
                Who(caller),
                Path(repo.to_string()),
                Json(api::PatchReq {
                    settings: json!({"layout": {}}),
                    trust_address: false,
                    release: false,
                }),
            )
        };
        // layout={"hello": (cut short: not JSON).
        let bad = "layout=%7B%22hello%22%3A";
        for (repo, refusal) in [
            ("seen", "u may not do that on seen (admin needed)"),
            ("hidden", "no repository hidden"),
        ] {
            let e = patch(repo).await.unwrap_err().to_string();
            assert_eq!(e, refusal);
            let saved = save(&app, &sid, &csrf, repo, bad).await;
            assert!(
                saved.contains(&e) && !saved.contains("not JSON"),
                "{repo}: {saved}"
            );
        }
        // Its admin is told what is wrong with the form.
        let saved = save(&app, &sid, &csrf, "mine", bad).await;
        assert!(saved.contains("layout: not JSON"), "{saved}");
        assert!(!saved.contains("Saved."), "{saved}");
        assert_eq!(
            app.engine.repo("mine").unwrap().settings["layout"],
            json!({})
        );
    }

    /// The settings form, and the new-repository form, set who may read
    /// a repository with a select of public, internal and private (the
    /// current one chosen), not a box; a save sets it, and a value that
    /// is none of them is refused.
    #[tokio::test(flavor = "multi_thread")]
    async fn visibility_surface_settings_form_has_a_visibility_select() {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        let n = pkgpod_engine::NewRepo {
            name: "hello".into(),
            format: probe::ID.into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({"visibility": "internal"}),
        };
        app.engine.create_repo(n, "test").unwrap();
        let u = app.auth.create_user("ann", "ann-password", true).unwrap();
        let (sid, csrf) = app.auth.create_session(&u).unwrap();
        let page = |path: &str| {
            let req = axum::http::Request::builder()
                .uri(path)
                .header(header::HOST, "localhost")
                .header(header::COOKIE, format!("{}={sid}", api::SESSION_COOKIE))
                .body(Body::empty())
                .unwrap();
            let app = app.clone();
            async move {
                let resp = crate::web::router(app).oneshot(req).await.unwrap();
                let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
                String::from_utf8(body.unwrap().to_vec()).unwrap()
            }
        };
        let select = |html: &str| {
            let at = html
                .find("<select name=\"visibility\">")
                .unwrap_or_else(|| panic!("no visibility select in:\n{html}"));
            let end = at + html[at..].find("</select>").unwrap();
            html[at..end].to_string()
        };
        let form = page("/r/hello/settings").await;
        assert!(!form.contains("name=\"public\""), "{form}");
        assert_eq!(
            select(&form),
            "<select name=\"visibility\"><option>public</option>\
             <option selected>internal</option><option>private</option>"
        );
        let new = page("/new").await;
        assert!(
            select(&new).contains("<option selected>private</option>"),
            "{new}"
        );
        let saved = save(&app, &sid, &csrf, "hello", "visibility=public").await;
        assert!(saved.contains("Saved."), "{saved}");
        assert_eq!(
            app.engine.repo("hello").unwrap().settings["visibility"],
            "public"
        );
        let form = page("/r/hello/settings").await;
        assert!(
            select(&form).contains("<option selected>public</option>"),
            "{form}"
        );
        let saved = save(&app, &sid, &csrf, "hello", "visibility=open").await;
        assert!(!saved.contains("Saved."), "{saved}");
        assert_eq!(
            app.engine.repo("hello").unwrap().settings["visibility"],
            "public"
        );
    }
}
