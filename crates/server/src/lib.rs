// SPDX-License-Identifier: AGPL-3.0-only
//! Loopback-only integration server for the Files repository.
#![forbid(unsafe_code)]
mod audit;
mod auth;
mod branding;
pub mod cleanup;
mod console;
mod dav;
mod delegated_packages;
mod delegation;
mod distribution;
mod downloads;
mod endpoints;
mod error;
mod expiry;
mod gates;
mod mcp;
mod oidc;
mod passkeys;
mod people;
mod routes;
pub use auth::initialize;
pub use distribution::proof::verify_apt_proof;
pub use pkgpod_sqlite::backup;
pub use pkgpod_storage::placement;
mod addresses;
mod alerts;
mod centers;
mod diagnostics;
mod files;
mod github;
mod load;
mod oci;
mod plans;
mod private_feed;
mod projects;
mod queue;
mod refs;
mod releases;
mod requests;
mod resumable;
mod schedule;
mod services;
mod source;
pub use source::InspectApt;
pub use source::child::serve as prepare_sync;
mod standards;
pub mod startup;
mod tls;
mod traffic;
pub use traffic::copy_pacing;
mod transfer;
mod trash;
mod webhook;
pub use pkgpod_sqlite::webhook::template::Policy as WebhookPolicy;
pub mod worker;

use axum::{
    Json, Router,
    extract::{
        Path, Query,
        rejection::{JsonRejection, QueryRejection},
    },
    http::header,
    response::IntoResponse,
    routing::{get, post, put},
};
use error::{ApiResult, bad, internal};
use pkgpod_model::{self as m, Distributions, Governance, Identity, Repository};
use pkgpod_storage::Store;
use serde::Deserialize;
use std::{path::Path as FsPath, sync::Arc};

#[derive(Clone)]
struct App {
    startup: Arc<startup::Startup>,
    passkeys: Option<Arc<passkeys::Provider>>,
    oidc: Option<Arc<oidc::Provider>>,
    database: pkgpod_sqlite::Database,
    feeds: Arc<private_feed::Cache>,
    store: Store,
    scheme: &'static str,
    uploads: Arc<oci::Uploads>,
    staging: Arc<resumable::Staging>,
    remote: Arc<source::Remote>,
    signing: pkgpod_sign::Keyring,
    compiling: Arc<tokio::sync::Semaphore>,
    dev: bool,
    hashing: Arc<tokio::sync::Semaphore>,
}

trait Catalog:
    Repository
    + Identity
    + Governance
    + Distributions
    + m::Delegations
    + m::Sources
    + m::SyncQueue
    + m::Releases
    + m::FileRequests
    + m::Merges
    + m::Branches
    + m::Lifecycle
    + m::Recycle
    + m::Audit
    + m::Gates
    + m::Folds
    + m::Standards
    + m::Appearance
    + m::Addresses
    + m::Centers
    + m::Directory
    + m::GithubApps
    + m::Projects
    + m::Operations
    + m::Alerts
    + m::Webhooks
    + pkgpod_sqlite::diagnostics::Diagnostics
{
}
impl<
    T: Repository
        + Identity
        + Governance
        + Distributions
        + m::Delegations
        + m::Sources
        + m::SyncQueue
        + m::Releases
        + m::FileRequests
        + m::Merges
        + m::Branches
        + m::Lifecycle
        + m::Recycle
        + m::Audit
        + m::Gates
        + m::Folds
        + m::Standards
        + m::Appearance
        + m::Addresses
        + m::Centers
        + m::Directory
        + m::GithubApps
        + m::Projects
        + m::Operations
        + m::Alerts
        + m::Webhooks
        + pkgpod_sqlite::diagnostics::Diagnostics,
> Catalog for T
{
}

struct Service {
    db: Arc<dyn Catalog>,
    store: Store,
    scheme: &'static str,
    uploads: Arc<oci::Uploads>,
    staging: Arc<resumable::Staging>,
    remote: Arc<source::Remote>,
    signing: pkgpod_sign::Keyring,
    compiling: Arc<tokio::sync::Semaphore>,
    dev: bool,
    hashing: Arc<tokio::sync::Semaphore>,
}

impl Service {
    async fn query<T: Send + 'static>(
        &self,
        f: impl FnOnce(&dyn Catalog) -> m::Result<T> + Send + 'static,
    ) -> ApiResult<T> {
        let db = self.db.clone();
        Ok(tokio::task::spawn_blocking(move || f(db.as_ref()))
            .await
            .map_err(internal)??)
    }
}

/// Local-only registration. No route accepts signing material.
pub fn import_signing_key(
    root: &FsPath,
    id: &str,
    file: &FsPath,
    fingerprint: &str,
) -> Result<pkgpod_sign::PublicKey, String> {
    if !root.join("catalog.sqlite").is_file() {
        return Err("expected an existing pkgpod data directory".into());
    }
    pkgpod_sign::Keyring::open(root.join("keys"))?.import(id, file, fingerprint)
}

pub struct ServeOptions {
    pub mcp_config: Option<std::path::PathBuf>,
    pub startup: startup::Startup,
    pub webhook_all_events: bool,
    pub webhook_config: Option<std::path::PathBuf>,
    pub webhook_url: Option<String>,
    pub webhook_key_file: Option<std::path::PathBuf>,
}
pub async fn serve(dev: bool, mut options: ServeOptions) -> Result<(), Box<dyn std::error::Error>> {
    let settings = &options.startup.effective;
    if dev && settings.production == Some(true) {
        return Err("Production cannot use --dev".into());
    }
    let root = settings
        .data_dir
        .as_ref()
        .expect("validated data directory");
    let tls = tls::start(settings)?;
    let scheme = if settings.public_https == Some(true) || tls.is_some() {
        "https"
    } else {
        "http"
    };
    let transport = if tls.is_some() { "https" } else { "http" };
    // Claim both endpoints before touching persistent state or starting workers.
    let dual = settings.dual_stack.unwrap_or_default();
    let deadline = settings.shutdown_seconds.expect("validated deadline");
    let listener =
        endpoints::Bound::bind(settings.listen.expect("validated listener"), dual).await?;
    let distribution = if let Some(addr) = settings.distribution_listen {
        Some(endpoints::Bound::bind(addr, dual).await?)
    } else {
        None
    };
    let management_url = format!("{transport}://{}", listener.local_addr()?);
    let distribution_url = distribution
        .as_ref()
        .map(|l| l.local_addr())
        .transpose()?
        .map(|a| format!("{transport}://{a}"));
    options.startup.report.management = Some(management_url.clone());
    options.startup.report.distribution = distribution_url.clone();
    if dev && settings.oidc_config.is_some() {
        return Err("OIDC sign-in requires an initialized catalog".into());
    }
    let oidc = settings
        .oidc_config
        .as_deref()
        .map(|path| oidc::Provider::load(path, scheme))
        .transpose()?
        .map(Arc::new);
    if dev && settings.passkey_origin.is_some() {
        return Err("Passkeys require an initialized catalog".into());
    }
    if options.startup.report.present && settings.log.as_deref() == Some("info") {
        eprintln!(
            "Loaded startup configuration from {}",
            options.startup.report.config
        );
    }
    std::fs::create_dir_all(root)?;
    let scheduler_lock = (!settings.external_worker.unwrap_or_default())
        .then(|| worker::lock(root))
        .transpose()?;
    let database = pkgpod_sqlite::Database::open(root.join("catalog.sqlite"))?;
    match (dev, database.initialized()?) {
        (false, false) => {
            return Err(
                "run pkgpod init --admin NAME --data-dir DIR --password-stdin first".into(),
            );
        }
        (true, true) => return Err("--dev requires a catalog with no accounts".into()),
        (true, false) => eprintln!("Development mode: local test catalog, no authentication"),
        _ => {}
    }
    let store = Store::open_reserved(
        &root.join("objects"),
        settings.volume.as_deref().unwrap_or_default(),
        settings.cache_dir.as_deref(),
        settings.cache_bytes.unwrap_or_default(),
        settings.reserve_bytes.unwrap_or_default(),
    )?;
    let media = store.clone();
    let database = database.with_publication_check(move || media.check_media())?;
    let service = App {
        feeds: Arc::default(),
        oidc,
        passkeys: settings
            .passkey_origin
            .as_deref()
            .map(passkeys::Provider::new)
            .transpose()?
            .map(Arc::new),
        scheme,
        staging: Arc::new(resumable::Staging::open(root.join("staging"))?),
        uploads: Arc::new(oci::Uploads::open(&root.join("uploads"))?),
        remote: Arc::new(source::Remote::new(
            settings.allow_upstream.as_deref().unwrap_or_default(),
            settings.upstream_config.as_deref(),
            traffic::Policy::load(settings.bandwidth.as_deref())?,
            schedule::Calendar::load(settings.sync_schedule.as_deref())?,
            database.clone(),
        )?),
        store,
        signing: pkgpod_sign::Keyring::open(root.join("keys"))?,
        compiling: Arc::new(tokio::sync::Semaphore::new(1)),
        database,
        startup: Arc::new(options.startup),
        dev,
        hashing: Arc::new(tokio::sync::Semaphore::new(2)),
    };
    let management = mcp::configure(
        management(),
        &service,
        options.mcp_config.as_deref(),
        &management_url,
    )?;
    let management = endpoints::guard_origin(management, &service, true);
    let distribution_routes =
        endpoints::guard_origin(packages().route("/", get(centers::root)), &service, false);
    let webhook = webhook::start(
        service.database.clone(),
        options.webhook_url.as_deref(),
        options.webhook_key_file.as_deref(),
        options.webhook_all_events,
        options.webhook_config.as_deref(),
    )?;
    let load_task = tokio::spawn(
        service
            .remote
            .load
            .clone()
            .monitor(service.database.clone(), service.store.clone()),
    );
    let alert_worker = tokio::spawn(alerts::run(service.database.clone()));
    let worker =
        scheduler_lock.map(|guard| tokio::spawn(source::scheduler(service.clone(), guard)));
    let audit_task = tokio::spawn(audit::daily(service.database.clone()));
    let expiry_timer = tokio::spawn(expiry::timer(service.database.clone()));
    let (stop, shutdown) = tokio::sync::watch::channel(());
    let sockets = async move {
        println!("{management_url}");
        if let Some(other) = distribution {
            println!("{}", distribution_url.expect("distribution address"));
            tokio::try_join!(
                listener.run(tls.clone(), management, service.clone(), shutdown.clone()),
                other.run(tls, distribution_routes, service, shutdown)
            )
            .map(|_| ())
        } else {
            listener
                .run(tls, management.merge(packages()), service, shutdown)
                .await
        }
    };
    endpoints::serve(
        sockets,
        stop,
        || {
            load_task.abort();
            audit_task.abort();
            alert_worker.abort();
            expiry_timer.abort();
            if let Some(worker) = worker {
                worker.abort();
            }
            if let Some(handle) = webhook {
                handle.abort();
            }
        },
        deadline,
    )
    .await?;
    Ok(())
}

fn management() -> Router<App> {
    let api = routes::api()
        .merge(invitations())
        .layer(axum::extract::DefaultBodyLimit::max(transfer::MAX_JSON))
        .fallback(|| async { error::ApiError::from(m::Error::NotFound).into_response() });
    console::router()
        .route("/metrics", get(diagnostics::metrics))
        .nest("/api/v1", api)
}

fn invitations() -> Router<App> {
    Router::new()
        .route("/r/{secret}", get(requests::page))
        .route("/r/{secret}/details", get(requests::details))
        .route("/r/{secret}/uploads", post(requests::begin))
        .route("/r/{secret}/uploads/{id}", put(requests::append))
        .route("/r/{secret}/uploads/{id}/finish", post(requests::finish))
        .route("/r/{secret}/uploads/{id}/status", get(requests::status))
}

fn packages() -> Router<App> {
    invitations()
        .route(
            "/_packages/{repo}/{format}/{*path}",
            get(private_feed::read),
        )
        .route("/s/{secret}", get(releases::shared))
        .route("/dav", axum::routing::any(dav::dispatch))
        .route("/dav/", axum::routing::any(dav::dispatch))
        .route("/dav/{*path}", axum::routing::any(dav::dispatch))
        .route("/v2", axum::routing::any(oci::dispatch))
        .route("/v2/", axum::routing::any(oci::dispatch))
        .route("/v2/{*rest}", axum::routing::any(oci::dispatch))
        .route("/{*path}", get(distribution::public))
}

type Payload<T> = Result<Json<T>, JsonRejection>;
type Params<T> = Result<Query<T>, QueryRejection>;
fn body<T>(input: Payload<T>) -> ApiResult<T> {
    input
        .map(|v| v.0)
        .map_err(|e| error::ApiError(e.status(), "invalid_json", e.body_text()))
}
fn params<T>(input: Params<T>) -> ApiResult<T> {
    input.map(|v| v.0).map_err(|e| bad(e.body_text()))
}
fn request_id(id: &str) -> ApiResult<()> {
    if !m::valid_request_id(id) {
        return Err(bad(
            "request_id must contain 1–80 letters, digits, hyphens or underscores",
        ));
    }
    Ok(())
}
async fn published_directory(
    s: Service,
    input: Payload<m::PublishedQuery>,
) -> ApiResult<Json<m::PublishedPage>> {
    let query = body(input)?;
    s.query(move |db| db.published_page(&query)).await.map(Json)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileQuery {
    #[serde(default)]
    readable: bool,
}

async fn profiles(
    s: Service,
    q: Params<ProfileQuery>,
) -> ApiResult<Json<Vec<m::RepositoryProfile>>> {
    let q = params(q)?;
    s.query(move |db| {
        if q.readable {
            db.readable_profiles()
        } else {
            db.profiles()
        }
    })
    .await
    .map(Json)
}
async fn save_profile(
    s: Service,
    input: Payload<m::ProfileInput>,
) -> ApiResult<Json<m::RepositoryProfile>> {
    let profile = body(input)?;
    s.query(move |db| db.save_profile(&profile)).await.map(Json)
}
#[derive(Deserialize)]
struct RepoFilter {
    name: Option<String>,
}
async fn repos(s: Service, query: Params<RepoFilter>) -> ApiResult<Json<Vec<m::Repo>>> {
    let filter = params(query)?.name;
    if filter.as_deref().is_some_and(|v| !m::valid_repo(v)) {
        return Err(bad("Invalid repository name"));
    }
    s.query(move |db| match filter {
        None => db.repos(),
        Some(name) => db.named_repo(&name),
    })
    .await
    .map(Json)
}
async fn create(s: Service, input: Payload<m::Create>) -> ApiResult<Json<m::Repo>> {
    let name = body(input)?.name;
    if !m::valid_repo(&name) {
        return Err(bad("Invalid repository name"));
    }
    s.query(move |db| db.create(&name)).await.map(Json)
}
async fn rollback(
    s: Service,
    Path(name): Path<String>,
    input: Payload<m::Rollback>,
) -> ApiResult<Json<m::Version>> {
    let op = body(input)?;
    request_id(&op.request_id)?;
    s.query(move |db| db.rollback(&name, &op)).await.map(Json)
}
async fn job(s: Service, Path((name, id)): Path<(String, String)>) -> ApiResult<Json<m::Version>> {
    s.query(move |db| db.job(&name, &id)).await.map(Json)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    before: Option<u64>,
    limit: Option<u32>,
    path: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobQuery {
    kind: Option<String>,
    before: Option<u64>,
    limit: Option<u32>,
}

async fn jobs(
    s: Service,
    Path(name): Path<String>,
    query: Params<JobQuery>,
) -> ApiResult<Json<m::JobPage>> {
    let p = params(query)?;
    let kind = p
        .kind
        .as_deref()
        .map(m::JobKind::parse)
        .transpose()?
        .unwrap_or_default();
    let n = page_limit(p.limit)?;
    s.query(move |db| db.jobs(&name, kind, p.before, n))
        .await
        .map(Json)
}

fn page_limit(limit: Option<u32>) -> ApiResult<u32> {
    let n = limit.unwrap_or(50);
    if !(1..=200).contains(&n) {
        return Err(bad("limit must be 1–200"));
    }
    Ok(n)
}
async fn versions(
    s: Service,
    Path(name): Path<String>,
    query: Params<Page>,
) -> ApiResult<Json<Vec<m::Version>>> {
    let p = params(query)?;
    if p.path.is_some() {
        return Err(bad("use history to filter by path"));
    }
    let n = page_limit(p.limit)?;
    s.query(move |db| db.versions(&name, p.before, n))
        .await
        .map(Json)
}
async fn history(
    s: Service,
    Path(name): Path<String>,
    query: Params<Page>,
) -> ApiResult<Json<Vec<m::Revision>>> {
    let p = params(query)?;
    let n = page_limit(p.limit)?;
    let path = p
        .path
        .filter(|p| m::valid_path(p))
        .ok_or_else(|| bad("Expected a file path"))?;
    s.query(move |db| db.history(&name, &path, p.before, n))
        .await
        .map(Json)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Compare {
    after: Option<String>,
    limit: Option<usize>,
    from: u64,
    to: u64,
}
async fn diff(
    s: Service,
    Path(name): Path<String>,
    query: Params<Compare>,
) -> ApiResult<Json<Vec<m::Change>>> {
    let p = params(query)?;
    if p.after.as_deref().is_some_and(|path| !m::valid_path(path))
        || p.limit.is_some_and(|n| !(1..=101).contains(&n))
    {
        return Err(bad("Expected a valid path and limit 1-101"));
    }
    s.query(move |db| db.diff_page(&name, p.from, p.to, p.after.as_deref(), p.limit))
        .await
        .map(Json)
}

async fn health() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/json")],
        r#"{"status":"ok"}"#,
    )
}

async fn spec() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/json")],
        include_str!("../../../api/openapi.json"),
    )
}
