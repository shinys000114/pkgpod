// SPDX-License-Identifier: AGPL-3.0-only

//! The web console: pages rendered on the server (askama, escaped by
//! default) with htmx for the parts that change.
//!
//! Every action calls the API's handler, so rights, plans and conflict
//! checks are the API's. Sessions are cookies (stored hashed); changes
//! need the session's CSRF token, which htmx sends from the body's
//! `hx-headers`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, FromRequestParts, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use pkgpod_engine::Kind;
use pkgpod_engine::settings::{Field, FieldKind};
use pkgpod_engine::tree::Entry;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{self, ApplyQ, Who};
use crate::auth::{Caller, Role};
use crate::{App, Error, Result};

type St = State<Arc<App>>;

mod account;
mod activity_page;
mod attention;
// Lane c (P10b): a device's login approved.
mod device;
// Lane d (P10b).
mod confirm;
mod forms;
mod held;
mod home;
pub(crate) mod login;
mod mirrors;
mod package;
mod packages;
// Lane k (P12a): the command palette's rows; Server › Branding, the
// logo, and what a pasted link to a page shows.
mod brand;
// Lane k (P12a): How to install's One line, addresses checked.
mod oneline;
mod palette;
// Lane k (P12a): what each setting does and costs, the same change
// from the command line and the API.
mod people;
mod plans;
mod proxy_package;
mod public;
mod set_help;
// Lane c (P10c): repositories' usage and quotas; Server → Sign-in.
mod quota;
mod repo_access;
mod repo_group;
mod repo_hosted;
mod repo_mirror;
mod repo_page;
mod repo_proxy;
mod repos;
// Lane b (P10c): the access review; how people sign in, locking out;
// the Make a token drawer.
mod person;
mod review;
mod scan;
mod schedules;
mod search;
mod second;
mod server;
mod server_hooks;
mod server_jobs;
mod server_logs;
mod server_signin;
mod settings;
mod token_new;
// Lane b (P10b): sign-in integrations.
mod sso;
mod states;
mod syncs;
mod tree;
mod usage;
mod versions;
// Lane l (P12a): lists in pages, the audit log, charts.
mod audit_log;
mod charts;
mod paging;
// Lane p (P12a): a package's scripts and two versions compared; a
// group's members changed in place, a member leaving; what a
// repository's page says above its tabs; whether an upstream is trusted.
mod member_edit;
mod pkg_scripts;
mod repo_intro;
mod repo_trust;
// Lane p (P12a): the server settings the Server tabs add; what setting
// the server up leaves; the empty screens; a proxy's package not
// fetched yet.
mod checklist;
mod proxy_miss;
mod repo_start;
mod server_more;

pub(crate) use account::*;
pub(crate) use activity_page::*;
pub(crate) use attention::*;
// Lane k (P12a): what a pasted link to a public page shows.
pub(crate) use brand::Og;
pub(crate) use forms::*;
pub(crate) use held::*;
pub(crate) use home::*;
pub(crate) use login::*;
pub(crate) use mirrors::*;
pub(crate) use package::*;
pub(crate) use packages::*;
pub(crate) use people::*;
pub(crate) use plans::*;
pub(crate) use proxy_package::*;
pub(crate) use public::*;
pub(crate) use repo_access::*;
pub(crate) use repo_group::*;
pub(crate) use repo_hosted::*;
pub(crate) use repo_mirror::*;
pub(crate) use repo_page::*;
pub(crate) use repo_proxy::*;
pub(crate) use repos::*;
pub(crate) use scan::*;
pub(crate) use schedules::*;
pub(crate) use search::*;
pub(crate) use second::*;
pub(crate) use server::*;
pub(crate) use server_hooks::*;
pub(crate) use server_jobs::*;
pub(crate) use server_logs::*;
pub(crate) use settings::*;
pub(crate) use states::*;
pub(crate) use syncs::*;
pub(crate) use tree::*;
pub(crate) use usage::*;
pub(crate) use versions::*;

const HTMX: &[u8] = include_bytes!("../../assets/htmx.min.js");
const CSS: &[u8] = include_bytes!("../../assets/style.css");
const JS: &[u8] = include_bytes!("../../assets/app.js");
const LOGIN_CSRF: &str = "pkgpod_login";

/// `ui/style-<hash>.css`: a new stylesheet gets a new URL.
fn css_path() -> &'static str {
    static P: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        let h = pkgpod_base::Digest::of(CSS).hex();
        format!("/ui/style-{}.css", &h[..12])
    })
}

/// `ui/app-<hash>.js`, as the stylesheet.
fn js_path() -> &'static str {
    static P: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        let h = pkgpod_base::Digest::of(JS).hex();
        format!("/ui/app-{}.js", &h[..12])
    })
}

pub fn router() -> Router<Arc<App>> {
    Router::new()
        .route("/", get(home))
        .route("/repos", get(home))
        .route("/mirrors", get(mirrors_page))
        .route("/new", get(new_repo_page))
        .route("/login", get(login_page).post(login))
        .route("/logout", post(logout))
        .route("/r/{repo}", get(repo_page))
        .route("/r/{repo}/tree", get(tree_part))
        .route("/r/{repo}/packages", get(packages_part))
        .route("/r/{repo}/versions", get(versions_part))
        .route("/r/{repo}/diff", get(diff_part))
        .route("/r/{repo}/settings", get(settings_part))
        .route("/r/{repo}/access", get(access_part))
        .route("/r/{repo}/badges", get(badges_part))
        .route("/r/{repo}/settings/keep", get(keep_part))
        .route("/r/{repo}/now", get(mirror_now))
        .route("/r/{repo}/members", get(members_part))
        .route("/r/{repo}/cache", get(cache_part))
        .route("/c/r/{repo}/cache/{action}", post(cache_change))
        .route("/r/{repo}/requests", get(requests_part))
        .route("/r/{repo}/which", get(which_part))
        .route("/c/r/{repo}/badge-token", post(badge_token_new))
        .route("/c/r/{repo}/cleanup", post(cleanup))
        .route("/c/r/{repo}/badge-token/delete", post(badge_token_drop))
        .route("/r/{repo}/use", get(use_part))
        .route("/c/r/{repo}/copy", post(repo_copy))
        .route("/admin/usage", get(usage_part))
        .route("/r/{repo}/activity", get(activity_part))
        .route("/r/{repo}/file", get(file_download))
        .route("/r/{repo}/p/{*name}", get(package_page))
        .route("/r/{repo}/held", get(held_part))
        .route("/r/{repo}/held/{id}", get(held_page))
        .route("/c/r/{repo}/held/{id}/release", post(held_release_c))
        .route("/c/r/{repo}/held/{id}/reject", post(held_reject_c))
        .route("/c/r/{repo}/states", post(state_change))
        .route("/c/r/{repo}/redact", post(redact_change))
        .route("/c/r/{repo}/unredact", post(unredact_change))
        .route("/c/r/{repo}/names/claim", post(name_claim_c))
        .route("/c/r/{repo}/scan", post(scan_start))
        .route("/c/r/{repo}/use-token", post(use_token))
        .route("/c/r/{repo}/tokens", post(repo_token_new))
        .route("/c/r/{repo}/tokens/{id}/revoke", post(repo_token_drop))
        .route("/c/r/{repo}/share", post(share_new))
        .route("/c/r/{repo}/share/{id}/revoke", post(share_drop))
        .route("/r/{repo}/actions", get(actions_part))
        .route("/c/repos", post(repo_create))
        .route("/c/repos/syncs", get(repo_syncs))
        .route("/c/r/{repo}/ops/{op}", post(op))
        .route(
            "/c/r/{repo}/upload",
            post(upload).layer(axum::extract::DefaultBodyLimit::max(
                crate::serving::MAX_UPLOAD as usize,
            )),
        )
        .route("/c/r/{repo}/remove", post(remove))
        .route("/c/r/{repo}/rollback", post(rollback))
        .route("/c/r/{repo}/promote", post(promote))
        .route("/c/r/{repo}/republish", post(republish))
        .route("/c/r/{repo}/labels", post(label))
        .route("/c/r/{repo}/labels/{label}/delete", post(unlabel))
        .route("/c/r/{repo}/labels/{label}/protect", post(label_protect))
        .route(
            "/c/r/{repo}/labels/{label}/unprotect",
            post(label_unprotect),
        )
        .route("/c/r/{repo}/settings", post(settings_save))
        // Lane k (P12a): the same change elsewhere; an address checked.
        .route("/c/r/{repo}/settings/cli", post(set_help::settings_cli))
        .route("/c/r/{repo}/addresses/check", post(oneline::address_check))
        .route("/c/r/{repo}/grants", post(grant))
        .route("/c/r/{repo}/grants/{subject}/delete", post(revoke))
        .route("/c/r/{repo}/delete", post(repo_delete))
        .route("/c/r/{repo}/secret", post(upstream_secret_set))
        .route("/c/r/{repo}/secret/delete", post(upstream_secret_drop))
        .route("/c/plans/{id}/apply", post(plan_apply))
        .route("/c/r/{repo}/sync", post(sync))
        .route("/c/r/{repo}/import", post(import))
        .route("/r/{repo}/jobs", get(jobs_part))
        .route("/jobs/{id}", get(job_page))
        .route("/jobs/{id}/log", get(job_log))
        .route("/jobs/{id}/stream", get(job_stream))
        .route("/c/jobs/{id}/cancel", post(job_cancel))
        .route("/c/jobs/{id}/allow-missing", post(job_allow_missing))
        .route("/search", get(search_page))
        .route("/search/rows", get(search_rows))
        .route("/search/contents", get(contents_page))
        .route("/search/contents/rows", get(contents_rows))
        .route("/account", get(account_page))
        .route("/c/password", post(password))
        .route("/c/tokens", post(token_create))
        .route("/c/tokens/{id}/delete", post(token_delete))
        .route("/admin/people", get(teams_page))
        .route("/teams", get(teams_page))
        .route("/c/users", post(user_create))
        .route("/c/users/{user}", post(user_change))
        .route("/c/users/{user}/delete", post(user_delete))
        .route("/c/teams", post(team_create))
        .route("/c/teams/{team}/delete", post(team_delete))
        .route("/c/teams/{team}/members", post(member))
        .route("/schedules", get(schedules_page))
        .route("/c/schedules/preview", get(schedule_preview))
        .route("/c/schedules/pause", post(schedules_pause))
        .route("/c/schedules/{repo}", post(schedule_set))
        .route("/admin/server", get(server_page))
        .route("/admin/server/jobs", get(server_jobs))
        .route("/admin/server/logs", get(server_logs))
        .route("/admin/server/status", get(server_status))
        .route("/admin/server/doctor", get(server_doctor))
        .route("/admin/server/{tab}", get(server_tab))
        .route("/c/hosts/{host}", post(host_set))
        .route("/c/hosts/{host}/clear", post(host_clear))
        .route("/c/hooks", post(server_hook_save))
        .route("/c/hooks/remove", post(server_hook_remove))
        .route("/c/hooks/{name}/test", post(server_hook_test))
        .route("/c/hooks/{name}/retry/{id}", post(server_hook_retry))
        .route("/c/webhooks", post(hook_set))
        .route("/c/webhooks/{name}/delete", post(hook_delete))
        .route("/c/webhooks/{name}/ping", post(hook_ping))
        .route("/c/webhooks/{name}/retry/{id}", post(hook_retry))
        .route("/c/trust", post(trust_set))
        .route("/c/trust/{name}/delete", post(trust_delete))
        .route("/c/listeners", post(listener_set))
        .route("/c/listeners/{name}/delete", post(listener_delete))
        .route("/c/keys/generate", post(key_generate))
        .route("/c/keys", post(key_add))
        .route("/c/keys/{name}/default", post(key_default))
        .route("/c/keys/{name}/delete", post(key_delete))
        .route("/c/keys/{name}/rotate/cancel", post(key_rotate_cancel))
        .route("/c/storages", post(storage_set))
        .route("/c/storages/{name}/delete", post(storage_delete))
        .route("/c/gc", post(gc))
        .route("/c/settings", post(settings_save_server))
        .route("/c/settings/ci", post(settings_save_ci))
        .route(
            "/ui/htmx-2.0.11.min.js",
            get(|| asset(HTMX, "text/javascript")),
        )
        .route(css_path(), get(|| asset(CSS, "text/css")))
        .route(js_path(), get(|| asset(JS, "text/javascript")))
        // lane a: people, activity, server
        .route("/activity", get(activity_page))
        .route("/people", get(people_page))
        .route("/people/rights", get(rights_part))
        .route("/c/check", post(server_check))
        .route("/c/backup", post(server_backup))
        // Lane a (P10b): the second step of signing in.
        .route("/login/second", get(second_page).post(second))
        .route("/login/second/key", post(second_key))
        // Lane b (P10b): signing in through a sign-in integration, and
        // My account's linked accounts.
        .route("/login/sso/{name}", get(sso::sso_start))
        .route("/login/sso/{name}/callback", get(sso::sso_callback))
        .route("/account/linked", get(sso::linked_part))
        // Lane a (P10e): one's entry at a directory linked.
        .route("/c/me/directory/{name}", post(sso::link_directory))
        // lane c (P10b): a device's login approved or denied
        .route(
            "/device",
            get(device::device_page).post(device::device_decide),
        )
        // Lane a (P10c): My account's second steps, linked accounts and
        // sessions.
        .route("/account/app", get(me_app_part))
        // Lane x (P10d): an app set up by one who has a second step,
        // one of them given first.
        .route("/c/me/totp/begin", post(me_totp_begin))
        .route("/c/me/totp/confirm", post(me_totp_confirm))
        .route("/c/me/totp/delete", post(me_totp_delete))
        .route("/c/me/recovery-codes", post(me_codes_new))
        .route("/c/me/keys/{id}/rename", post(me_key_rename))
        .route("/c/me/keys/{id}/delete", post(me_key_delete))
        .route("/c/me/identities/{id}/delete", post(me_identity_delete))
        .route("/c/me/sessions/{id}/delete", post(me_session_end))
        .route("/c/me/sessions/delete", post(me_sessions_end))
        // Lane b (P10c): the access review, its CSV, a grant removed
        // from it.
        .route("/people/review", get(review::review_page))
        .route("/people/review.csv", get(review::review_csv))
        .route("/c/people/review/revoke", post(review::review_revoke))
        // Lane b (P10c): a person's second step turned off, their
        // browsers logged out, an account unlinked; locking them out.
        .route(
            "/c/users/{user}/two-step/delete",
            post(person::two_step_off),
        )
        .route(
            "/c/users/{user}/sessions/delete",
            post(person::sessions_end),
        )
        .route(
            "/c/users/{user}/identities/{id}/delete",
            post(person::identity_unlink),
        )
        .route("/people/{user}/offboard", get(person::offboard_page))
        .route("/c/users/{user}/offboard", post(person::offboard_apply))
        // Lane b (P10c): a token made from People's drawer.
        .route("/c/tokens/make", post(token_new::token_make))
        // Lane c (P10c): a hosted repository's usage and its quota.
        .route("/r/{repo}/usage", get(quota::usage_bar_part))
        .route("/c/r/{repo}/usage/measure", post(quota::usage_measure))
        // Lane c (P10c): Server → Sign-in, its previews and changes.
        .route("/admin/server/signin", get(server_signin::server_signin))
        .route(
            "/admin/server/signin/two-factor",
            get(server_signin::two_preview),
        )
        .route(
            "/admin/server/signin/idle",
            get(server_signin::idle_preview),
        )
        .route("/admin/server/signin/rules", get(server_signin::rules_get))
        .route("/c/signin/settings", post(server_signin::signin_settings))
        .route("/c/signin", post(server_signin::signin_add))
        .route("/c/signin/{name}", post(server_signin::signin_change))
        .route(
            "/c/signin/{name}/delete",
            post(server_signin::signin_remove),
        )
        .route("/c/signin/{name}/rules", post(server_signin::rules_change))
        // Lane c (P10e): the versions of a file of a hosted files
        // repository, and one of them deleted.
        .route("/r/{repo}/history", get(tree::history_part))
        .route("/c/r/{repo}/history/delete", post(tree::history_delete_c))
        // Lane k (P12a): the command palette's rows.
        .route("/palette", get(palette::palette_json))
        // Lane k (P12a): Server › Branding's changes; the logo, to anyone.
        .route("/c/settings/branding", post(brand::branding_save))
        .route("/c/settings/logo", post(brand::logo_save))
        .route("/c/settings/logo/delete", post(brand::logo_remove))
        .route("/ui/logo", get(brand::logo_get))
        // Lane l (P12a): the audit log, the server's and one's own
        // repositories', as pages and CSV; how long rows are kept.
        .route("/admin/server/audit", get(audit_log::server_audit))
        .route("/admin/server/audit.csv", get(audit_log::server_csv))
        .route("/activity/audit", get(audit_log::activity_audit))
        .route("/activity/audit.csv", get(audit_log::activity_csv))
        .route("/c/settings/audit", post(audit_log::audit_days_save))
        // Lane l (P12a): charts of downloads, read after their pages.
        .route("/r/{repo}/chart/downloads", get(charts::downloads_part))
        .route("/r/{repo}/chart/package", get(charts::package_part))
        // Lane p (P12a): a package's scripts and two versions compared;
        // a group's members, a member leaving; the part above a
        // repository's tabs; an upstream trusted; the server settings
        // the Server tabs add, key rotations; the setup list; the empty
        // screens; a proxy's package fetched now.
        .route("/r/{repo}/scripts", get(pkg_scripts::scripts_part))
        .route("/r/{repo}/compare", get(pkg_scripts::compare_part))
        .route("/c/r/{repo}/members", post(member_edit::members_change))
        .route("/r/{repo}/members/pick", get(member_edit::pick_part))
        .route("/c/r/{repo}/leave", post(member_edit::leave))
        .route("/r/{repo}/intro", get(repo_intro::intro_part))
        .route("/c/r/{repo}/trust", post(repo_trust::trust_save))
        .route("/c/server/allow", post(server_more::allow_save))
        .route("/c/server/proxy", post(server_more::proxy_save))
        .route("/c/server/disk", post(server_more::disk_save))
        .route("/c/server/cache", post(server_more::cache_save))
        .route("/c/server/requests", post(server_more::requests_save))
        .route("/c/keys/rotate", post(server_more::rotate_start))
        .route("/c/keys/{name}/rotate/end", post(server_more::rotate_end))
        .route("/admin/checklist", get(checklist::home_part))
        .route("/c/checklist/hide", post(checklist::hide))
        .route(
            "/c/checklist/admin-file/delete",
            post(checklist::admin_file_delete),
        )
        .route("/c/r/{repo}/start-token", post(repo_start::start_token))
        .route("/r/{repo}/empty", get(repo_start::proxy_empty))
        .route("/c/r/{repo}/fetch", post(proxy_miss::fetch))
}

/// The management listener's headers, on every answer (the router's,
/// so its fallback's too).
pub(crate) async fn security_headers(mut r: Response) -> Response {
    let html = r
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t.starts_with("text/html"));
    let h = r.headers_mut();
    if html {
        // Pages can show secrets once (new tokens): never cache them.
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        // Images from anywhere: a repository's badges are shown from its
        // own address (another origin than the console's), as a README
        // would show them. Nothing else leaves 'self'.
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self'; style-src 'self'; \
                 img-src 'self' data: https: http:; \
                 frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            ),
        );
    }
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    r
}

async fn asset(body: &'static [u8], ty: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, ty),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        body,
    )
        .into_response()
}

// ---- who is looking ----

/// The person on a console page: a session, or a redirect to log in.
pub struct Viewer {
    caller: Caller,
    s: Shell,
    app: Arc<App>,
    /// What needs the viewer ([`attention()`]), read once, when a page's
    /// frame is first drawn (never for a part, a poll or a change).
    attn: std::sync::OnceLock<(Vec<Notice>, bool, bool)>,
}

/// What the page frame shows.
#[derive(Clone)]
pub struct Shell {
    pub user: String,
    pub admin: bool,
    pub csrf: String,
    pub css: &'static str,
    pub js: &'static str,
    pub section: &'static str,
    pub version: &'static str,
    /// What needs the viewer, worst first: the server's in the band
    /// under the top bar, the rest on the home page and in the bell's
    /// count ([`Notice::wide`]).
    pub attention: Vec<Notice>,
    /// The viewer is an admin of a team: People is in the menu, where
    /// they manage its members.
    pub team_admin: bool,
    /// The viewer has not logged in ([`AnonOk`]): the top bar has
    /// Repositories, the search and Log in, nothing else.
    pub guest: bool,
    /// Where Log in goes: the login page, and back to this page after.
    pub login: String,
    /// Lane c (P10e): device logins are on and the console's address
    /// set: the menu has Log in a device (`/device` answers).
    pub devices: bool,
    /// Lane k (P12a): the server's name, accent and logo.
    pub brand: crate::ops::brand::Brand,
    /// Lane k (P12a): what a pasted link to this page shows, on pages
    /// anyone may see, to who has not logged in.
    pub og: Option<brand::Og>,
}

impl Shell {
    fn anon() -> Shell {
        Shell {
            user: String::new(),
            admin: false,
            csrf: String::new(),
            css: css_path(),
            js: js_path(),
            section: "",
            version: pkgpod_base::version(),
            attention: Vec::new(),
            team_admin: false,
            guest: false,
            login: "/login".into(),
            devices: false,
            brand: Default::default(),
            og: None,
        }
    }

    /// The top bar's entry of the section: repos, activity, people,
    /// server; none for the viewer's own pages and search.
    pub fn nav(&self) -> &'static str {
        match self.section {
            "repos" | "mirrors" => "repos",
            "activity" | "jobs" | "schedules" => "activity",
            "people" => "people",
            "server" => "server",
            _ => "",
        }
    }

    /// Whether People is in the menu: to server admins, and to admins
    /// of a team, who manage its members there.
    pub fn sees_people(&self) -> bool {
        self.admin || self.team_admin
    }

    /// What needs the viewer of its repositories or its own: the home
    /// page's list, the bell's count.
    pub fn strip(&self) -> Vec<&Notice> {
        self.attention.iter().filter(|n| !n.wide).collect()
    }

    /// What of the server needs the viewer: the band on every page.
    pub fn band(&self) -> Vec<&Notice> {
        self.attention.iter().filter(|n| n.wide).collect()
    }

    /// Whether something in the band is bad (not a warning).
    pub fn band_bad(&self) -> bool {
        self.band().iter().any(|n| n.level == "bad")
    }
}

pub struct ToLogin;

impl IntoResponse for ToLogin {
    fn into_response(self) -> Response {
        // htmx requests follow HX-Redirect; others a plain redirect.
        let mut r = Redirect::to("/login").into_response();
        r.headers_mut()
            .insert("HX-Redirect", HeaderValue::from_static("/login"));
        r
    }
}

impl FromRequestParts<Arc<App>> for Viewer {
    type Rejection = Response;

    async fn from_request_parts(p: &mut Parts, app: &Arc<App>) -> Result<Self, Response> {
        Viewer::of_session(p, app)
            .map_err(|r| *r)?
            .ok_or_else(|| ToLogin.into_response())
    }
}

/// A redirect to log in that comes back to `login`'s `next` (a page of
/// a repository that is not public, or not there, as an anonymous
/// viewer is answered: the same either way).
pub struct ToLoginNext(String);

impl IntoResponse for ToLoginNext {
    fn into_response(self) -> Response {
        let mut r = Redirect::to(&self.0).into_response();
        if let Ok(v) = HeaderValue::from_str(&self.0) {
            r.headers_mut().insert("HX-Redirect", v);
        }
        r
    }
}

/// The routes a viewer who has not logged in may GET ([`AnonOk`]): the
/// repositories, a public repository's page and the parts its tabs
/// load (its packages, files, versions, how to install, a proxy's
/// packages kept, a group's members), its files' downloads (what the
/// API's tree and export give anyone too), a package's page, and
/// search. Every other route asks to log in ([`Viewer`]),
/// and a handler that takes [`AnonOk`] on a route not here does too.
pub(crate) const ANON_OK: &[&str] = &[
    "/",
    "/repos",
    "/r/{repo}",
    "/r/{repo}/packages",
    "/r/{repo}/tree",
    "/r/{repo}/versions",
    "/r/{repo}/use",
    "/r/{repo}/file",
    "/r/{repo}/cache",
    "/r/{repo}/members",
    "/r/{repo}/p/{*name}",
    "/search",
    "/search/rows",
    // Lane c (P10e): the versions of a file, read as its tree is.
    "/r/{repo}/history",
    // Lane k (P12a): the command palette's rows (the public
    // repositories, to who has not logged in).
    "/palette",
    // Lane l (P12a): charts of downloads, read as the page is.
    "/r/{repo}/chart/downloads",
    "/r/{repo}/chart/package",
    // Lane p (P12a): a package's scripts and two versions compared;
    // the part above a repository's tabs; an empty proxy's Cache tab.
    "/r/{repo}/scripts",
    "/r/{repo}/compare",
    "/r/{repo}/intro",
    "/r/{repo}/empty",
];

/// The viewer of a route of [`ANON_OK`]: a session's, as [`Viewer`];
/// else, on a GET, one who has not logged in and reads what anyone
/// may ([`Caller::anonymous`]): of a route that names a repository,
/// only a public one (one that is not, or is not there, is answered
/// alike: log in, then back here); of another, while a repository is
/// public (none: log in, as before). It makes no session, cookie or
/// CSRF token.
pub struct AnonOk(pub Viewer);

impl FromRequestParts<Arc<App>> for AnonOk {
    type Rejection = Response;

    async fn from_request_parts(p: &mut Parts, app: &Arc<App>) -> Result<Self, Response> {
        if let Some(v) = Viewer::of_session(p, app).map_err(|r| *r)? {
            return Ok(AnonOk(v));
        }
        let safe = p.method == axum::http::Method::GET || p.method == axum::http::Method::HEAD;
        let route = p.extensions.get::<axum::extract::MatchedPath>();
        if !safe || !route.is_some_and(|m| ANON_OK.contains(&m.as_str())) {
            return Err(ToLogin.into_response());
        }
        let named = route.is_some_and(|m| m.as_str().contains("{repo}"));
        let repo = match Path::<HashMap<String, String>>::from_request_parts(p, app).await {
            Ok(Path(m)) => m.get("repo").cloned(),
            Err(_) => None,
        };
        let app2 = app.clone();
        let open = pkgpod_proto::client::spawn_blocking(move || match repo {
            None if named => false,
            Some(n) => app2
                .engine
                .repo(&n)
                .is_ok_and(|r| crate::serving::visibility(&app2, &r).is_public()),
            None => app2.engine.repos().is_ok_and(|all| {
                all.iter()
                    .any(|r| crate::serving::visibility(&app2, r).is_public())
            }),
        })
        .await
        .unwrap_or(false);
        let login = login_href(p);
        match (open, named) {
            (true, _) => Ok(AnonOk(Viewer {
                caller: Caller::anonymous(),
                s: Shell {
                    guest: true,
                    login,
                    ..Shell::anon()
                },
                app: app.clone(),
                attn: std::sync::OnceLock::new(),
            })),
            (false, true) => Err(ToLoginNext(login).into_response()),
            (false, false) => Err(ToLogin.into_response()),
        }
    }
}

/// The login page's address that comes back to the page asked for
/// (a part's: the page it is a part of, as htmx says it).
fn login_href(p: &Parts) -> String {
    let page = p
        .headers
        .get("hx-request")
        .and(p.headers.get("hx-current-url"))
        .and_then(|v| v.to_str().ok())
        .and_then(|u| u.split_once("://"))
        .and_then(|(_, rest)| rest.find('/').map(|i| rest[i..].to_string()));
    let here = page
        .or_else(|| p.uri.path_and_query().map(|x| x.as_str().to_string()))
        .and_then(|h| local_path(&h))
        .unwrap_or_else(|| "/".into());
    format!(
        "/login?next={}",
        crate::serving::percent_encode(&here).replace('+', "%2B")
    )
}

/// `next` as a place in the console to go back to: a path of its own
/// (one `/` first, no `\\`, no control character), else none, so that
/// a link to log in never sends anyone elsewhere.
pub(crate) fn local_path(next: &str) -> Option<String> {
    let ok = next.starts_with('/')
        && !next.starts_with("//")
        && !next.contains('\\')
        && !next.chars().any(char::is_control);
    ok.then(|| next.to_string())
}

impl Viewer {
    /// The viewer of a session: none without one (or with one that
    /// ended); a change without the session's CSRF token is refused.
    fn of_session(p: &Parts, app: &Arc<App>) -> Result<Option<Viewer>, Box<Response>> {
        let Some(sid) = api::cookie(&p.headers, api::session_cookie(app, &p.headers)) else {
            return Ok(None);
        };
        let Some((user, csrf)) = app.auth.session(&sid) else {
            return Ok(None);
        };
        // Changes need the session's CSRF token (htmx sends it).
        let safe = p.method == axum::http::Method::GET || p.method == axum::http::Method::HEAD;
        if !safe
            && p.headers.get("x-csrf-token").and_then(|v| v.to_str().ok()) != Some(csrf.as_str())
        {
            return Err(Box::new(err_part(Error::Forbidden(
                "missing or wrong X-CSRF-Token; reload the page".into(),
            ))));
        }
        let caller = Caller {
            user: Some(user.clone()),
            scope: None,
        };
        Ok(Some(Viewer {
            s: Shell {
                user: user.name.clone(),
                admin: user.admin,
                csrf,
                ..Shell::anon()
            },
            caller,
            app: app.clone(),
            attn: std::sync::OnceLock::new(),
        }))
    }

    fn who(&self) -> Who {
        Who(self.caller.clone())
    }

    /// The viewer has not logged in ([`AnonOk`]).
    pub(crate) fn guest(&self) -> bool {
        self.s.guest
    }

    /// What a part says of error `e` ([`err_part`]); to a viewer who
    /// has not logged in, a refusal to read is to log in, then back.
    pub(crate) fn part_err(&self, e: Error) -> Response {
        match e {
            Error::Unauthorized if self.guest() => {
                ToLoginNext(self.s.login.clone()).into_response()
            }
            e => err_part(e),
        }
    }

    /// The frame of a page of `section`. What needs the viewer is read
    /// (from the database) on the blocking threads, the first time.
    /// Whether the viewer is an admin of a team is read with it. A
    /// viewer who has not logged in is shown neither.
    async fn shell(&self, section: &'static str) -> Shell {
        let brand = brand::brand_of(&self.app).await;
        if self.guest() {
            return Shell {
                section,
                brand,
                ..self.s.clone()
            };
        }
        let (attention, team_admin, devices) = match self.attn.get() {
            Some(a) => a.clone(),
            None => {
                let (app, c) = (self.app.clone(), self.caller.clone());
                let read = pkgpod_proto::client::spawn_blocking(move || {
                    let team_admin = !c.is_admin()
                        && c.user
                            .as_ref()
                            .is_some_and(|u| app.auth.is_team_admin(u.id));
                    let devices = api::device::device_page(&app).is_ok();
                    (attention(&app, &c), team_admin, devices)
                })
                .await;
                self.attn.get_or_init(|| read.unwrap_or_default()).clone()
            }
        };
        Shell {
            section,
            attention,
            team_admin,
            devices,
            brand,
            ..self.s.clone()
        }
    }
}

fn render(t: &impl Template) -> Response {
    match t.render() {
        Ok(h) => Html(h).into_response(),
        Err(e) => {
            tracing::error!("template: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "template error").into_response()
        }
    }
}

#[derive(Template)]
#[template(path = "message.html")]
struct Message {
    ok: bool,
    lines: Vec<String>,
}

/// A result line (or an error) in place of a form's result area.
fn msg(ok: bool, text: impl Into<String>) -> Response {
    render(&Message {
        ok,
        lines: vec![text.into()],
    })
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorPage {
    s: Shell,
    title: &'static str,
    text: String,
}

/// A page that cannot be shown, said as a page in the console's frame
/// with the error's status (JSON is for the API's callers).
fn page_err(s: Shell, e: Error) -> Response {
    if s.guest && matches!(e, Error::Unauthorized) {
        return ToLoginNext(s.login).into_response();
    }
    let st = e.status();
    if st.is_server_error() {
        tracing::error!("{e}");
    }
    let title = match st {
        StatusCode::NOT_FOUND => "Nothing here",
        StatusCode::FORBIDDEN => "Not allowed",
        _ => "Something went wrong",
    };
    let mut r = render(&ErrorPage {
        s,
        title,
        text: e.told(),
    });
    *r.status_mut() = st;
    r
}

/// A full page, or what kept it from being shown.
fn page(s: Shell, r: Result<Response>) -> Response {
    r.unwrap_or_else(|e| page_err(s, e))
}

/// A form's answer that takes the whole tab's place: the form points at
/// its own result area, where an error stays beside it.
fn to_tab(mut r: Response) -> Response {
    r.headers_mut()
        .insert("HX-Retarget", HeaderValue::from_static("#tab"));
    r
}

/// What a form is told of error `e`: the server's own failure in fixed
/// words, logged ([`Error::told`]); the client's in its own.
fn told(e: impl Into<Error>) -> String {
    let e = e.into();
    if e.status().is_server_error() {
        tracing::error!("{e}");
    }
    e.told()
}

/// What a form is told of a task that panicked (the server logged it).
fn panicked() -> String {
    pkgpod_proto::Failed::default().to_string()
}

/// A form's error beside it: the server's own failure in fixed words,
/// logged ([`Error::told`]).
fn err_part(e: Error) -> Response {
    let mut r = msg(false, told(e));
    // htmx swaps error responses only if told; keep 200 for parts.
    *r.status_mut() = StatusCode::OK;
    r
}

// Where a repository fetches from, and a job whole, are shown on the
// console's pages as everywhere: never to a viewer who has not logged
// in.
pub(crate) use crate::jobs::whole_to;
pub(crate) use crate::serving::sees_upstream;

fn json_of<T>(r: Result<Json<T>>) -> Result<T> {
    r.map(|j| j.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A form's error names no path of the server: its own failure is
    /// told in fixed words, the client's in their own.
    #[tokio::test]
    async fn error_bodies_name_no_path() {
        let at = std::path::Path::new("/srv/pkgpod/storages/main/store/tmp");
        let io = pkgpod_base::Error::io(at, std::io::ErrorKind::PermissionDenied.into());
        for (e, said, not) in [
            (Error::Base(io), "internal error", "/srv/pkgpod"),
            (
                Error::Invalid("hello is not a gem".into()),
                "hello is not a gem",
                "internal",
            ),
        ] {
            let r = err_part(e);
            assert_eq!(r.status(), StatusCode::OK);
            let body = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
            let body = String::from_utf8(body.to_vec()).unwrap();
            assert!(body.contains(said) && !body.contains(not), "{body}");
        }
        // What a form says in its own line (a repository made without
        // its dists, a card's note): the engine's errors alike, and a
        // task that panicked in fixed words.
        let io = pkgpod_base::Error::io(at, std::io::ErrorKind::NotADirectory.into());
        assert_eq!(told(pkgpod_engine::Error::Base(io)), "internal error");
        let db = pkgpod_engine::Error::Db(rusqlite::Error::InvalidQuery);
        assert_eq!(told(db), "internal error");
        let client = pkgpod_engine::Error::Invalid("no dist named x".into());
        assert_eq!(told(client), "no dist named x");
        assert_eq!(panicked(), "internal error");
    }

    /// The AGPL asks a server used over a network to offer its source:
    /// every console page links to it, beside the version.
    #[test]
    fn pages_link_to_the_source() {
        let s = Shell {
            user: "ann".into(),
            ..Shell::anon()
        };
        let html = NotFoundPage { s }.render().unwrap();
        let link = format!("<a href=\"{}\">", env!("CARGO_PKG_REPOSITORY"));
        assert!(html.contains(&link), "no source link in:\n{html}");
    }

    /// The frame: the top bar's menu by role with the section marked, a
    /// search box, the bell counting what needs the viewer of its
    /// repositories, the server's matters in a band, the name menu; no
    /// inline style or script (the CSP refuses them).
    #[test]
    fn frame_menus_and_attention() {
        let notice = |wide: bool, level: &'static str, subject: &str| Notice {
            level,
            subject: subject.into(),
            text: "sync failed 2 min ago".into(),
            href: "/jobs/7".into(),
            action: "See why",
            wide,
        };
        let frame = |admin: bool, section: &'static str, attention: Vec<Notice>| {
            let s = Shell {
                user: "ann".into(),
                admin,
                section,
                attention,
                ..Shell::anon()
            };
            ErrorPage {
                s,
                title: "Nothing here",
                text: "no repository acme".into(),
            }
            .render()
            .unwrap()
        };
        let admin = frame(
            true,
            "repos",
            vec![
                notice(false, "bad", "hello"),
                notice(true, "warn", "Signing key main"),
            ],
        );
        for want in [
            "<header class=\"top\">",
            "<a href=\"/\" aria-current=\"page\">Repositories</a>",
            "<a href=\"/activity\">Activity</a>",
            "<a href=\"/people\">People</a>",
            "<a href=\"/admin/server\">Server</a>",
            "<form class=\"top-search\" method=\"get\" action=\"/search\"",
            "<a class=\"bell\" href=\"/#attention\"",
            "<span>1</span></a>",
            "<div class=\"band\" role=\"status\"><p><b>Signing key main</b>",
            "data-pop=\"me-menu\"",
            "<a href=\"/account\">My account</a>",
            "<a href=\"/account#tokens\">My tokens</a>",
            "hx-post=\"/logout\"",
            "class=\"item theme-switch\"",
        ] {
            assert!(admin.contains(want), "{want}: {admin}");
        }
        // What is a repository's is on the home page, not in the band.
        assert!(!admin.contains("<b>hello</b>"), "{admin}");
        let user = frame(false, "schedules", Vec::new());
        for want in [
            "<a href=\"/activity\" aria-current=\"page\">Activity</a>",
            "<a href=\"/people\">My teams</a>",
        ] {
            assert!(user.contains(want), "{want}: {user}");
        }
        assert!(!user.contains(">People</a>"), "{user}");
        // An admin of a team manages it under People.
        let lead = ErrorPage {
            s: Shell {
                user: "ann".into(),
                section: "people",
                team_admin: true,
                ..Shell::anon()
            },
            title: "Nothing here",
            text: String::new(),
        }
        .render()
        .unwrap();
        assert!(
            lead.contains("<a href=\"/people\" aria-current=\"page\">People</a>"),
            "{lead}"
        );
        assert!(
            !lead.contains("My teams") && !lead.contains("/admin/"),
            "{lead}"
        );
        for not in [
            "/admin/",
            "class=\"bell\"",
            "class=\"band",
            "menu-btn",
            "class=\"side\"",
        ] {
            assert!(!user.contains(not), "{not}: {user}");
        }
        let bad = frame(true, "server", vec![notice(true, "bad", "disk /srv")]);
        assert!(bad.contains("<div class=\"band bad\""), "{bad}");
        assert!(bad.contains("<a href=\"/admin/server\" aria-current=\"page\">Server</a>"));
        for page in [&admin, &user, &bad] {
            assert!(!page.contains(" style=") && !page.contains("<script>"));
            // No handler attribute (onclick=, onload=, ...).
            let handler = page.match_indices(" on").any(|(i, _)| {
                let rest = &page[i + 3..];
                let word = rest.trim_start_matches(|c: char| c.is_ascii_lowercase());
                word.len() < rest.len() && word.starts_with('=')
            });
            assert!(!handler, "{page}");
            assert!(page.contains("</script>\n<script src=\""));
        }
    }

    /// The frame of who has not logged in: Repositories, the search and
    /// Log in (back to the page after), the version and the source; no
    /// menu of a user, bell, band or CSRF token, whatever the shell
    /// holds.
    #[test]
    fn a_guest_s_frame_logs_in_and_nothing_more() {
        let s = Shell {
            guest: true,
            login: "/login?next=%2Fr%2Fhello".into(),
            section: "repos",
            attention: vec![Notice {
                level: "bad",
                subject: "disk /srv".into(),
                text: "is full".into(),
                href: "/admin/server".into(),
                action: "See why",
                wide: true,
            }],
            ..Shell::anon()
        };
        let page = ErrorPage {
            s,
            title: "Nothing here",
            text: String::new(),
        }
        .render()
        .unwrap();
        for want in [
            "<header class=\"top\">",
            "<a href=\"/\" aria-current=\"page\">Repositories</a>",
            "<form class=\"top-search\" method=\"get\" action=\"/search\"",
            "<a class=\"btn small guest-login\" href=\"/login?next=%2Fr%2Fhello\">Log in</a>",
            &format!("<a href=\"{}\">source</a>", env!("CARGO_PKG_REPOSITORY")),
            "<body>",
        ] {
            assert!(page.contains(want), "{want}: {page}");
        }
        for not in [
            "/activity",
            "/people",
            "/admin/",
            "/account",
            "class=\"bell\"",
            "class=\"band",
            "me-menu",
            "/logout",
            "X-CSRF-Token",
            "disk /srv",
        ] {
            assert!(!page.contains(not), "{not}: {page}");
        }
    }

    /// Where logging in comes back to: a path of the console's own,
    /// never another site.
    #[test]
    fn login_comes_back_only_to_a_page_here() {
        for ok in [
            "/",
            "/r/hello",
            "/r/hello?tab=versions&v=2",
            "/search?q=acme",
        ] {
            assert_eq!(local_path(ok).as_deref(), Some(ok));
        }
        for bad in [
            "",
            "r/hello",
            "//example.org/",
            "/\\example.org",
            "https://example.org/",
            "/r/hello\nSet-Cookie: x",
        ] {
            assert_eq!(local_path(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn progress_from_a_log() {
        let log = "t sync started\nt pool: 10/400\nt noble: fetched\nt pool: 200/400\nt got x\n";
        assert_eq!(
            log_progress(log),
            (Some(50), "200 of 400 pool files".into())
        );
        assert_eq!(log_progress("t listing\n").0, None);
        assert_eq!(
            op_title("Remove a version (or every version) of a crate; lockfiles break.").0,
            "Remove a version (or every version) of a crate"
        );
        assert_eq!(op_title("Remove manifests no tag reaches (through indexes, or as their subject's referrers).").0,
            "Remove manifests no tag reaches");
    }

    /// Every format's operation's help splits into a title and a
    /// sentence that reads on its own, not into a title and a bracket's
    /// end, nor at a `.` inside a word (a file name's).
    #[test]
    fn operations_have_titles() {
        let (_d, app) = crate::serving::proxy::tests::app();
        for f in app.engine.formats() {
            for o in f.ops() {
                let (title, rest) = op_title(o.help);
                let whole = |t: &str| t.matches('(').count() == t.matches(')').count();
                assert!(
                    title.len() <= 48
                        && !title.is_empty()
                        && !title.ends_with([' ', '.', ':', ';'])
                        && whole(&title)
                        && whole(&rest),
                    "{} {}: {title:?} / {rest:?}",
                    f.id(),
                    o.name
                );
            }
        }
        let fold = "Make dated files (hello-20261201.img) versions of one file each: in each.";
        assert_eq!(
            op_title(fold),
            (
                "Make dated files (hello-20261201.img) versions of one file each".into(),
                "in each.".into()
            )
        );
        assert_eq!(
            op_title("Move a file."),
            ("Move a file".into(), String::new())
        );
    }

    #[test]
    fn readers_lines_leave_out_publishing() {
        for l in [
            "Upload",
            "Publish",
            "Publish and install",
            "Push an image",
            "Deploy (mvn deploy)",
            "A labelled version",
        ] {
            assert!(for_publishing(l), "{l}");
        }
        for l in ["Install", "Add the repository", "Note", "Dists"] {
            assert!(!for_publishing(l), "{l}");
        }
    }

    #[test]
    fn counts_in_words() {
        assert_eq!(plural(1, "error"), "1 error");
        assert_eq!(plural(0, "warning"), "0 warnings");
        assert_eq!(plural(2, "warning"), "2 warnings");
    }
}
