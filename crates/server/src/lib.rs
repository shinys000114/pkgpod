// SPDX-License-Identifier: AGPL-3.0-only
//! Loopback-only integration server for the Files repository.
#![forbid(unsafe_code)]
mod auth;
pub mod cleanup;
mod dav;
mod distribution;
mod error;
mod passkeys;
mod people;
pub use auth::initialize;
pub use pkgpod_sqlite::backup;
mod diagnostics;
mod files;
mod oci;
mod plans;
mod releases;
mod resumable;
mod source;
mod standards;
mod tls;
mod webhook;
pub mod worker;

use axum::{
    Json, Router,
    extract::{
        Path, Query,
        rejection::{JsonRejection, QueryRejection},
    },
    http::header,
    response::{Html, IntoResponse},
    routing::{get, post, put},
};
use error::{ApiResult, bad, internal};
use pkgpod_model::{self as m, Distributions, Governance, Identity, Repository};
use pkgpod_storage::Store;
use serde::Deserialize;
use std::{net::SocketAddr, path::Path as FsPath, sync::Arc};

#[derive(Clone)]
struct App {
    passkeys: Option<Arc<passkeys::Provider>>,
    database: pkgpod_sqlite::Database,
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
    + m::Sources
    + m::Releases
    + m::Merges
    + m::Folds
    + m::Standards
    + pkgpod_sqlite::diagnostics::Diagnostics
{
}
impl<
    T: Repository
        + Identity
        + Governance
        + Distributions
        + m::Sources
        + m::Releases
        + m::Merges
        + m::Folds
        + m::Standards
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

pub struct ServeOptions {
    pub passkey_origin: Option<String>,
    pub external_worker: bool,
    pub webhook_url: Option<String>,
    pub webhook_key_file: Option<std::path::PathBuf>,
    pub upstreams: Vec<String>,
    pub public_https: bool,
    pub https: Option<(std::path::PathBuf, std::path::PathBuf)>,
    pub volumes: Vec<std::path::PathBuf>,
    pub cache: Option<std::path::PathBuf>,
    pub cache_bytes: u64,
    pub reserve_bytes: u64,
}
pub async fn serve(
    addr: SocketAddr,
    root: &FsPath,
    dev: bool,
    options: ServeOptions,
) -> Result<(), Box<dyn std::error::Error>> {
    if !addr.ip().is_loopback() {
        return Err("this development build accepts loopback addresses only".into());
    }
    std::fs::create_dir_all(root)?;
    let scheduler_lock = (!options.external_worker)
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
        &options.volumes,
        options.cache.as_deref(),
        options.cache_bytes,
        options.reserve_bytes,
    )?;
    let media = store.clone();
    let database = database.with_publication_check(move || media.check_media())?;
    if dev && options.passkey_origin.is_some() {
        return Err("Passkeys require an initialized catalog".into());
    }
    let service = App {
        passkeys: options
            .passkey_origin
            .as_deref()
            .map(passkeys::Provider::new)
            .transpose()?
            .map(Arc::new),
        scheme: if options.public_https || options.https.is_some() {
            "https"
        } else {
            "http"
        },
        staging: Arc::new(resumable::Staging::open(root.join("staging"))?),
        uploads: Arc::new(oci::Uploads::open(&root.join("uploads"))?),
        remote: Arc::new(source::Remote::new(&options.upstreams, database.clone())?),
        store,
        signing: pkgpod_sign::Keyring::open(root.join("keys"))?,
        compiling: Arc::new(tokio::sync::Semaphore::new(1)),
        database,
        dev,
        hashing: Arc::new(tokio::sync::Semaphore::new(2)),
    };
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let webhook = webhook::start(
        service.database.clone(),
        options.webhook_url.as_deref(),
        options.webhook_key_file.as_deref(),
    )?;
    let worker =
        scheduler_lock.map(|guard| tokio::spawn(source::scheduler(service.clone(), guard)));
    if let Some((cert, key)) = &options.https {
        let tls = tls::Tls::load(listener, cert, key)?;
        listen(tls, "https", service).await?;
    } else {
        listen(listener, "http", service).await?;
    }
    if let Some(worker) = worker {
        worker.abort();
    }
    if let Some(handle) = webhook {
        handle.abort();
    }
    Ok(())
}

async fn listen<L: axum::serve::Listener<Addr = SocketAddr>>(
    listener: L,
    transport: &str,
    service: App,
) -> std::io::Result<()> {
    println!("{transport}://{}", listener.local_addr()?);
    axum::serve(listener, routes(service))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
}

fn routes(state: App) -> Router {
    use distribution::groups;
    let api = Router::new()
        .route(
            "/repos/{name}/fold-dates/preview",
            post(files::fold_preview),
        )
        .route("/repos/{name}/fold-dates", post(files::fold_dates))
        .route("/passkeys/config", get(passkeys::config))
        .route("/passkeys", get(passkeys::list))
        .route("/passkeys/register/start", post(passkeys::register))
        .route("/passkeys/register/finish", post(passkeys::save))
        .route("/passkeys/{id}/remove", post(passkeys::remove))
        .route("/passkeys/login/start", post(passkeys::start))
        .route("/passkeys/login/finish", post(passkeys::login))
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
        .route("/repos/{name}/merge/preview", post(releases::preview_merge))
        .route("/repos/{name}/merge", post(releases::merge))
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
            "/repos/{name}/distribution",
            get(distribution::current).post(distribution::deploy),
        )
        .route("/repos/{name}/install", get(distribution::install))
        .route("/auth/login", post(auth::login))
        .route("/auth/cli", post(auth::cli))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/me", get(auth::me))
        .route("/users", get(people::users).post(people::create_user))
        .route("/users/{name}", put(people::set_enabled))
        .route("/teams", get(people::teams).post(people::create_team))
        .route("/teams/{name}", put(people::set_members))
        .route("/repos/{name}/access", get(people::access))
        .route(
            "/repos/{name}/grants",
            get(people::grants).put(people::set_grants),
        )
        .route("/repos/{name}/policy", put(people::set_policy))
        .route("/tokens", get(auth::tokens).post(auth::issue))
        .route("/tokens/{id}", axum::routing::delete(auth::revoke))
        .route("/plans/{id}/review", get(people::review))
        .route("/plans/{id}/approve", post(people::approve))
        .route("/previews", post(plans::preview))
        .route("/plans", post(plans::save))
        .route("/plans/{id}", get(plans::show))
        .route("/plans/{id}/apply", post(plans::apply))
        .route("/health", get(health))
        .route("/openapi.json", get(spec))
        .route("/repos", get(repos).post(create))
        .route("/repos/{name}/uploads", post(resumable::begin))
        .route("/repos/{name}/uploads/{id}", put(resumable::append))
        .route("/repos/{name}/uploads/{id}/finish", post(resumable::finish))
        .route("/blobs", put(files::upload))
        .route("/repos/{name}/publish", post(files::publish))
        .route("/repos/{name}/files", get(files::snapshot))
        .route("/repos/{name}/download", get(files::download))
        .route("/repos/{name}/versions", get(versions))
        .route("/repos/{name}/history", get(history))
        .route("/repos/{name}/diff", get(diff))
        .route("/repos/{name}/rollback", post(rollback))
        .route("/repos/{name}/jobs/{id}", get(job))
        .fallback(|| async { error::ApiError::from(m::Error::NotFound).into_response() });
    Router::new()
        .route("/metrics", get(diagnostics::metrics))
        .route(
            "/",
            get(|| async { Html(include_str!("../../../console/index.html")) }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../console/app.js"),
                )
            }),
        )
        .route(
            "/style.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("../../../console/style.css"),
                )
            }),
        )
        .route(
            "/identity.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../console/identity.js"),
                )
            }),
        )
        .route(
            "/sources.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../console/sources.js"),
                )
            }),
        )
        .route(
            "/oci.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../console/oci.js"),
                )
            }),
        )
        .route(
            "/upload.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../console/upload.js"),
                )
            }),
        )
        .route(
            "/standards.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../console/standards.js"),
                )
            }),
        )
        .route(
            "/passkeys.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../console/passkeys.js"),
                )
            }),
        )
        .route(
            "/merge.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../console/merge.js"),
                )
            }),
        )
        .route(
            "/releases.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../console/releases.js"),
                )
            }),
        )
        .route(
            "/groups.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../console/groups.js"),
                )
            }),
        )
        .route(
            "/distribution.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../console/distribution.js"),
                )
            }),
        )
        .nest("/api/v1", api)
        .route("/s/{secret}", get(releases::shared))
        .route("/dav", axum::routing::any(dav::dispatch))
        .route("/dav/", axum::routing::any(dav::dispatch))
        .route("/dav/{*path}", axum::routing::any(dav::dispatch))
        .route("/v2", axum::routing::any(oci::dispatch))
        .route("/v2/", axum::routing::any(oci::dispatch))
        .route("/v2/{*rest}", axum::routing::any(oci::dispatch))
        .route("/{*path}", get(distribution::public))
        .layer(axum::middleware::map_response(auth::no_store))
        .with_state(state)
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
async fn repos(s: Service) -> ApiResult<Json<Vec<m::Repo>>> {
    s.query(|db| db.repos()).await.map(Json)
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
impl Page {
    fn limit(&self) -> ApiResult<u32> {
        let n = self.limit.unwrap_or(50);
        if !(1..=200).contains(&n) {
            return Err(bad("limit must be 1–200"));
        }
        Ok(n)
    }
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
    let n = p.limit()?;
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
    let n = p.limit()?;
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
    from: u64,
    to: u64,
}
async fn diff(
    s: Service,
    Path(name): Path<String>,
    query: Params<Compare>,
) -> ApiResult<Json<Vec<m::Change>>> {
    let p = params(query)?;
    s.query(move |db| db.diff(&name, p.from, p.to))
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
