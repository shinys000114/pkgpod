// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit management API methods, grouped by responsibility.
//! The parent router applies the JSON limit and fallback to the combined API.
use super::*;
use distribution::groups;

fn accounts() -> Router<App> {
    Router::new()
        .route("/auth/oidc/config", get(oidc::config))
        .route("/auth/oidc/start", get(oidc::start))
        .route("/auth/oidc/callback", get(oidc::callback))
        .route("/auth/oidc/account", get(oidc::account))
        .route("/passkeys/config", get(passkeys::config))
        .route("/passkeys", get(passkeys::list))
        .route("/passkeys/register/start", post(passkeys::register))
        .route("/passkeys/register/finish", post(passkeys::save))
        .route("/passkeys/{id}/remove", post(passkeys::remove))
        .route("/passkeys/login/start", post(passkeys::start))
        .route("/passkeys/login/finish", post(passkeys::login))
        .route("/auth/login", post(auth::login))
        .route("/auth/cli", post(auth::cli))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/me", get(auth::me))
        .route("/auth/context", get(people::context))
        .route("/people", get(people::overview))
        .route("/directory", get(people::links))
        .route("/directory/preview", post(people::directory_preview))
        .route("/directory/apply", post(people::directory_apply))
        .route("/users", get(people::users).post(people::create_user))
        .route("/users/{name}", put(people::set_enabled))
        .route("/teams", get(people::teams).post(people::create_team))
        .route("/teams/{name}", put(people::set_members))
        .route("/repos/{name}/context", get(people::repository_context))
        .route("/repos/{name}/access", get(people::access))
        .route(
            "/repos/{name}/paths",
            get(people::paths).put(people::set_paths),
        )
        .route(
            "/repos/{name}/grants",
            get(people::grants).put(people::set_grants),
        )
        .route("/repos/{name}/policy", put(people::set_policy))
        .route("/service-accounts", get(services::list))
        .route(
            "/service-accounts/{name}",
            axum::routing::put(services::set),
        )
        .route("/service-accounts/{name}/disable", post(services::disable))
        .route(
            "/service-accounts/{name}/tokens",
            get(services::tokens).post(services::issue),
        )
        .route(
            "/service-accounts/{name}/tokens/{id}",
            axum::routing::delete(services::revoke),
        )
        .route(
            "/delegations",
            get(delegation::list).post(delegation::issue),
        )
        .route("/delegations/device", post(mcp::device::decision))
        .route("/delegations/preview", post(delegation::preview))
        .route(
            "/delegations/{id}",
            axum::routing::delete(delegation::revoke),
        )
        .route(
            "/delegations/{id}/permissions",
            get(delegation::permissions),
        )
        .route("/delegations/{id}/history", get(delegation::history))
        .route("/delegations/{id}/restrict", post(delegation::restrict))
        .route("/delegations/{id}/rotate", post(delegation::rotate))
        .route("/tokens", get(auth::tokens).post(auth::issue))
        .route("/tokens/{id}", axum::routing::delete(auth::revoke))
}

fn transfers() -> Router<App> {
    Router::new()
        .route(
            "/repos/{name}/requests",
            get(requests::list).post(requests::issue),
        )
        .route("/repos/{name}/requests/{id}", get(requests::inbox))
        .route(
            "/repos/{name}/requests/{id}/files/{receipt}",
            get(requests::inspect),
        )
        .route("/repos/{name}/requests/{id}/close", post(requests::close))
        .route("/repos/{name}/requests/{id}/review", post(requests::review))
        .route("/groups/{name}/upload", post(groups::upload))
        .route("/repos/{name}/upload-limits", get(transfer::limits))
        .route("/repos/{name}/uploads", post(resumable::begin))
        .route("/repos/{name}/uploads/{id}", put(resumable::append))
        .route("/repos/{name}/uploads/{id}/finish", post(resumable::finish))
        .route("/blobs", put(files::upload))
        .route("/repos/{name}/file-preview", post(downloads::preview))
        .route("/repos/{name}/download-list", post(downloads::manifest))
        .route("/repos/{name}/download-tar", post(downloads::archive))
        .route("/repos/{name}/download", get(files::download))
}

fn lifecycle() -> Router<App> {
    Router::new()
        .route(
            "/repos/{name}/fold-dates/preview",
            post(files::fold_preview),
        )
        .route("/repos/{name}/fold-dates", post(files::fold_dates))
        .route(
            "/templates",
            get(standards::templates).post(standards::define),
        )
        .route("/templates/create", post(standards::create))
        .route(
            "/templates/{name}/{version}",
            axum::routing::delete(standards::retire),
        )
        .route(
            "/repos/{name}/settings",
            get(standards::settings).put(standards::change),
        )
        .route("/expiry", get(expiry::schedules).post(expiry::change))
        .route(
            "/repos/{name}/retention",
            get(expiry::rules).put(expiry::set),
        )
        .route("/repos/{name}/retention/preview", post(expiry::preview))
        .route("/trash", get(trash::list))
        .route("/repos/{name}/trash", post(trash::discard))
        .route("/trash/{name}/restore", post(trash::recover))
        .route("/audit/retention/preview", post(audit::preview))
        .route("/audit/retention", post(audit::apply))
}

fn revisions() -> Router<App> {
    Router::new()
        .route("/repos/{name}/refs", get(refs::list).post(refs::edit))
        .route("/repos/{name}/refs/publish", post(refs::publish))
        .route("/repos/{name}/refs/merge/preview", post(refs::preview))
        .route(
            "/repos/{name}/refs/selection/preview",
            post(refs::preview_selection),
        )
        .route("/repos/{name}/refs/selection", post(refs::selection))
        .route("/repos/{name}/refs/merge", post(refs::merge))
        .route("/repos/{name}/merge/preview", post(releases::preview_merge))
        .route("/repos/{name}/merge", post(releases::merge))
        .route("/published-directory", post(published_directory))
        .route("/repository-profiles", get(profiles).post(save_profile))
        .route("/repos", get(repos).post(create))
        .route("/repos/{name}/publish", post(files::publish))
        .route("/repos/{name}/files", get(files::snapshot))
        .route("/repos/{name}/versions", get(versions))
        .route("/repos/{name}/history", get(history))
        .route("/repos/{name}/diff", get(diff))
        .route("/repos/{name}/restore", post(files::restore))
        .route("/repos/{name}/rollback", post(rollback))
}

fn automation() -> Router<App> {
    Router::new()
        .route("/alerts", get(alerts::list))
        .route("/alerts/rules", post(alerts::save))
        .route("/alerts/trial", post(alerts::trial))
        .route("/alerts/control", post(alerts::control))
        .route("/alerts/process", post(alerts::process))
        .route("/webhooks", get(webhook::list))
        .route("/webhooks/{id}", get(webhook::detail))
        .route("/webhooks/{id}/retry", post(webhook::retry))
        .route(
            "/repos/{name}/github/{installation}/{repository}",
            get(github::target).post(github::notify),
        )
        .route("/github/installations", get(github::list))
        .route("/github/installations/refresh", post(github::refresh))
        .route("/github/installations/select", post(github::select))
        .route("/github/installations/report", post(github::report))
        .route("/gates/policies", post(gates::save))
        .route("/gates/policies/{name}", get(gates::policy))
        .route("/gates/results", post(gates::record))
        .route("/gates/results/{sequence}", get(gates::result))
        .route("/gates/evaluate", post(gates::report))
}

fn hosting() -> Router<App> {
    Router::new()
        .route("/sources", get(source::list).post(source::create))
        .route("/sources/{name}", get(source::show))
        .route("/sources/{name}/sync", post(source::sync))
        .route("/repos/{name}/fork", post(source::fork))
        .route("/groups", get(groups::list).post(groups::publish))
        .route("/groups/preview", post(groups::preview))
        .route("/groups/{name}", get(groups::show))
        .route(
            "/keys",
            get(distribution::keys).post(distribution::generate),
        )
        .route("/distributions", get(distribution::list))
        .route(
            "/repos/{name}/distribution/history",
            get(distribution::proof::history),
        )
        .route(
            "/repos/{name}/distribution/proof/{generation}",
            get(distribution::proof::export),
        )
        .route(
            "/repos/{name}/distribution/refresh",
            post(distribution::refresh_apt),
        )
        .route(
            "/repos/{name}/distribution",
            get(distribution::current).post(distribution::deploy),
        )
        .route(
            "/repos/{name}/install",
            get(distribution::install).post(distribution::preview),
        )
        .route("/addresses/preview", post(addresses::preview))
        .route("/addresses", post(addresses::change))
        .route("/centers", get(centers::list).post(centers::save))
        .route("/centers/{id}/page", get(centers::private_page))
}

fn delivery() -> Router<App> {
    Router::new()
        .route("/search", get(releases::search))
        .route(
            "/repos/{name}/shares",
            get(releases::shares).post(releases::share),
        )
        .route(
            "/repos/{name}/shares/{id}",
            axum::routing::delete(releases::revoke),
        )
        .route("/bundles", get(releases::bundles).post(releases::freeze))
        .route("/bundles/{name}", get(releases::bundle))
        .route("/channels", get(releases::channels))
        .route(
            "/channels/{name}",
            get(releases::channel).put(releases::promote),
        )
}

fn planning() -> Router<App> {
    Router::new()
        .route("/plans/{id}/review", get(people::review))
        .route("/plans/{id}/approve", post(people::approve))
        .route("/project-catalog", get(projects::catalog))
        .route("/project-preview", post(projects::preview))
        .route("/projects", get(projects::list).post(projects::apply))
        .route("/projects/{id}", get(projects::show).put(projects::edit))
        .route("/projects/{id}/resume", post(projects::resume))
        .route("/operations/preview", post(plans::operation_preview))
        .route(
            "/operations/plans",
            get(plans::operation_pending).post(plans::operation_save),
        )
        .route(
            "/operations/plans/{id}/reject",
            post(plans::operation_reject),
        )
        .route("/operations/plans/{id}", get(plans::operation_show))
        .route(
            "/operations/plans/{id}/apply",
            post(source::operation_apply),
        )
        .route("/previews", post(plans::preview))
        .route("/plans", post(plans::save))
        .route("/plans/{id}", get(plans::show))
        .route("/plans/{id}/apply", post(plans::apply))
}

fn monitoring() -> Router<App> {
    Router::new()
        .route("/queue", get(queue::list).post(queue::enqueue))
        .route("/queue/{id}", get(queue::show))
        .route("/queue/{id}/decision", post(queue::decide))
        .route("/branding", get(branding::get).put(branding::save))
        .route("/startup", get(startup::running))
        .route("/audit", get(audit::list))
        .route("/audit/verify", get(audit::verify))
        .route("/inspection", get(diagnostics::inspect))
        .route("/configuration/import", post(diagnostics::import))
        .route("/diagnostics", get(diagnostics::snapshot))
        .route("/diagnostics/placement", get(diagnostics::placement))
        .route("/health", get(health))
        .route("/openapi.json", get(spec))
        .route("/repos/{name}/jobs", get(jobs))
        .route("/repos/{name}/jobs/{id}", get(job))
}

pub(super) fn api() -> Router<App> {
    Router::new()
        .merge(accounts())
        .merge(transfers())
        .merge(lifecycle())
        .merge(revisions())
        .merge(automation())
        .merge(hosting())
        .merge(delivery())
        .merge(planning())
        .merge(monitoring())
}
