// SPDX-License-Identifier: AGPL-3.0-only
//! A source publishes a verified manifest as one generation. A mirror
//! materializes the declared bodies immediately, a proxy on first read.
mod archive;
pub(crate) mod pull;
mod registry_auth;
pub use archive::InspectApt;
pub(crate) mod child;
pub(super) mod directory;
pub(crate) mod policy;
pub(super) mod registry;
mod remote;
mod rsync;

use super::{
    App, Payload, Service as HttpService, Store, body,
    distribution::{admin, guide},
    error::{ApiError, ApiResult, bad, internal},
};
use axum::{Json, extract::Path, http::StatusCode};
use pkgpod_model::{self as m, Distribution, Error, Source, SourceInput};
use pkgpod_sqlite::Database;
pub(crate) use remote::{Remote, base};
use std::{
    fs::File,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(crate) fn upstream(message: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_GATEWAY, "upstream", message.into())
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub(super) async fn list(s: HttpService) -> ApiResult<Json<Vec<Source>>> {
    s.query(|db| db.sources()).await.map(Json)
}
pub(super) async fn show(s: HttpService, Path(name): Path<String>) -> ApiResult<Json<Source>> {
    s.query(move |db| db.source(&name)).await.map(Json)
}
pub(super) async fn create(s: HttpService, input: Payload<SourceInput>) -> ApiResult<Json<Source>> {
    admin(&s).await?;
    let mut input = body(input)?;
    input.validate_files_mode()?;
    if input.config.format == "conan" && input.config.prefix.is_empty() {
        return Err(bad(
            "Choose a separate prefix for Conan 2 to keep /v2/ available for OCI",
        ));
    }
    if input.config.apt_policy.is_some() {
        return Err(bad(
            "Mirrors and proxies retain the signed upstream APT policy",
        ));
    }
    if input.config.format == "oci" {
        crate::oci::destination(&input.name, &mut input.config)?;
        crate::oci::check_images(&input)?;
    } else if !input.images.is_empty() {
        return Err(bad("Image selectors require an OCI source"));
    }
    if input
        .config
        .key_routes
        .as_ref()
        .is_some_and(|r| !r.extra_key.is_empty())
    {
        return Err(bad("A mirror or proxy must retain its upstream key"));
    }
    if matches!(input.config.format.as_str(), "helm" | "cran") {
        let mut dest = input.config.clone();
        let selectors = std::mem::take(&mut dest.components);
        if !(1..=64).contains(&selectors.len())
            || selectors
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != selectors.len()
            || selectors.iter().any(|s| {
                let (name, version) = s
                    .split_once('@')
                    .map_or((s.as_str(), None), |(n, v)| (n, Some(v)));
                !m::valid_repo(name)
                    || version.is_some_and(|v| {
                        v.is_empty()
                            || v.len() > 128
                            || !v
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
                    })
            })
        {
            return Err(bad("Choose 1–64 distinct NAME or NAME@VERSION components."));
        }
        guide::validate(&dest)?;
    } else if input.config.format == "conda" {
        let mut dest = input.config.clone();
        let platforms = std::mem::take(&mut dest.architectures);
        let supported =
            |name: &String| m::valid_repo(name) && (name == "noarch" || name.contains('-'));
        if platforms.len() > 16
            || platforms
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != platforms.len()
            || !platforms.iter().all(supported)
        {
            return Err(bad(
                "Choose up to 16 distinct Conda subdirectories, such as linux-64",
            ));
        }
        guide::validate(&dest)?;
    } else if input.config.format == "arch" {
        let mut dest = input.config.clone();
        let db = std::mem::take(&mut dest.suite);
        if !(db.is_empty() || m::valid_repo(&db)) {
            return Err(bad("Choose a valid Arch database name"));
        }
        guide::validate(&dest)?;
    } else if input.config.format == "apk" {
        let mut dest = input.config.clone();
        let archs = std::mem::take(&mut dest.architectures);
        if !(1..=16).contains(&archs.len())
            || archs.iter().collect::<std::collections::HashSet<_>>().len() != archs.len()
            || !archs.iter().all(|a| m::valid_repo(a))
        {
            return Err(bad("Choose 1–16 distinct architectures for an APK source"));
        }
        guide::validate(&dest)?;
    } else {
        guide::validate_publication(&input.config)?;
    }
    if input.config.format == "terraform"
        && (!input.config.key.is_empty() || input.config.key_routes.is_some())
    {
        return Err(bad(
            "Terraform proxies preserve upstream provider signatures",
        ));
    }
    let registry = m::registry_proxy(&input.config.format);
    if registry && input.mode != "proxy" {
        return Err(bad("Language registries require proxy mode"));
    }
    if !registry
        && !matches!(
            &*input.config.format,
            "files" | "rpm" | "deb" | "apk" | "arch" | "oci" | "helm" | "cran" | "ipk" | "conda"
        )
    {
        return Err(bad("Unsupported upstream format"));
    }
    let url = s.remote.approved(&input.url)?;
    if url.scheme() == "rsync"
        && (input.mode != "mirror"
            || !(input.config.format == "deb"
                || (input.config.format == "files" && input.files_mode == "directory")))
    {
        return Err(bad(
            "rsync requires an APT mirror or a Files directory mirror",
        ));
    }
    if input.config.version != 0
        || !m::valid_repo(&input.name)
        || !matches!(&*input.mode, "mirror" | "proxy")
    {
        return Err(bad(
            "Choose a new mirror or proxy name with base version zero",
        ));
    }
    if input.interval != 0 && !(60..=604800).contains(&input.interval) {
        return Err(bad("Use 0 for manual sync or 60–604800 seconds"));
    }
    if (input.config.format != "arch"
        && (registry
            || matches!(
                input.config.format.as_str(),
                "files" | "apk" | "oci" | "helm" | "cran" | "ipk" | "conda"
            ))
            != input.key_armor.is_empty())
        || input.key_armor.len() > 256 * 1024
    {
        return Err(bad(
            "Provide one public key for APT, RPM or a signed Arch mirror",
        ));
    }
    let name = input.name.clone();
    s.query(move |db| match db.access(&name) {
        Err(Error::NotFound) => Ok(()),
        Ok(_) => Err(Error::Exists),
        Err(e) => Err(e),
    })
    .await?;
    refresh(&s.into(), input).await.map(Json)
}

pub(super) async fn sync(
    s: HttpService,
    Path(name): Path<String>,
    payload: Payload<m::SyncInput>,
) -> ApiResult<Json<Source>> {
    let version = body(payload)?.version;
    let mut source = s.query(move |db| db.source(&name)).await?;
    if source.version != version {
        return Err(Error::Conflict(source.version).into());
    }
    source.input.config.version = version;
    refresh(&s.into(), source.input).await.map(Json)
}

// Only these capabilities are needed to fetch and publish a source.
// No signing keyring, listener or HTTP upload area is opened by the worker.
struct Service {
    db: Arc<dyn m::Sources>,
    store: Store,
    remote: Arc<Remote>,
    guard: Option<Arc<File>>,
}

impl From<HttpService> for Service {
    fn from(value: HttpService) -> Self {
        Self {
            db: value.db,
            store: value.store,
            remote: value.remote,
            guard: None,
        }
    }
}

impl Service {
    async fn query<T: Send + 'static>(
        &self,
        f: impl FnOnce(&dyn m::Sources) -> m::Result<T> + Send + 'static,
    ) -> ApiResult<T> {
        let db = self.db.clone();
        // A blocking commit can outlive cancellation of its async task.
        let guard = self.guard.clone();
        Ok(tokio::task::spawn_blocking(move || {
            let _held = guard;
            f(db.as_ref())
        })
        .await
        .map_err(internal)??)
    }
}

async fn refresh(s: &Service, input: SourceInput) -> ApiResult<Source> {
    let _permit = s.remote.sync.acquire().await.map_err(internal)?;
    let p = prepare(s, input).await?;
    s.query(move |db| db.sync_source(&p.input, &p.release, &p.files, &p.entries))
        .await
}

pub(super) async fn operation_apply(
    s: HttpService,
    Path(id): Path<String>,
) -> ApiResult<Json<m::OperationPlan>> {
    apply_saved_operation(s, id)
        .await
        .map_err(crate::plans::review_again)
}

async fn apply_saved_operation(s: HttpService, id: String) -> ApiResult<Json<m::OperationPlan>> {
    let key = id.clone();
    let group = s.query(move |db| db.operation_group(&key)).await?;
    if let Some(input) = group {
        let (group, entries) = crate::distribution::groups::compile(&s, input).await?;
        return s
            .query(move |db| db.operation_publish_group(&id, &group, &entries))
            .await
            .map(Json);
    }
    let key = id.clone();
    let input = s.query(move |db| db.operation_source(&key)).await?;
    if let Some(input) = input {
        // Only a mirror operation needs external preparation. Never hold the
        // SQLite transaction across network I/O. Recheck the plan at commit.
        let db = s.db.clone();
        let service: Service = s.into();
        let _permit = service.remote.sync.acquire().await.map_err(internal)?;
        let prepared = prepare(&service, input).await?;
        let plan = tokio::task::spawn_blocking(move || db.operation_apply(&id, Some(&prepared)))
            .await
            .map_err(internal)??;
        Ok(Json(plan))
    } else {
        s.query(move |db| db.operation_apply(&id, None))
            .await
            .map(Json)
    }
}

// Both direct and isolated preparation expand the same validated APT
// inventory exactly once. Never transfer a second copy over the worker pipe.
fn mount_apt(mut p: m::PreparedSync) -> m::PreparedSync {
    if p.input.config.format == "deb" {
        archive::mount(&mut p.entries, &p.files, &guide::prefix(&p.input.config));
    }
    p
}

async fn prepare(s: &Service, input: SourceInput) -> ApiResult<m::PreparedSync> {
    prepare_compact(s, input).await.map(mount_apt)
}

async fn prepare_compact(s: &Service, input: SourceInput) -> ApiResult<m::PreparedSync> {
    let base = input.config.version;
    let archive = match archive::read(s, &input).await {
        Ok(archive) => archive,
        Err(e) => {
            if base > 0 && s.guard.is_none() {
                let name = input.name.clone();
                let detail = e.2.chars().take(512).collect::<String>();
                s.query(move |db| db.source_failed(&name, base, now(), &detail))
                    .await?;
            }
            return Err(e);
        }
    };
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(internal)?;
    let mut config = input.config.clone();
    config.version += 1;
    let release = Distribution {
        repo: input.name.clone(),
        config,
        fingerprint: archive.fingerprint,
        created_at: now(),
        generation: hex::encode(random),
    };
    Ok(m::PreparedSync {
        input,
        release,
        files: archive.files,
        entries: archive.entries,
    })
}

pub(super) async fn fork(
    s: HttpService,
    Path(name): Path<String>,
    input: Payload<m::ForkInput>,
) -> ApiResult<Json<m::Forked>> {
    admin(&s).await?;
    let input = body(input)?;
    if !m::valid_repo(&input.name) || input.version == 0 || input.version > i64::MAX as u64 {
        return Err(bad(
            "Expected a new repository name and a pinned source version",
        ));
    }
    let version = input.version;
    let source = name.clone();
    let snapshot = s
        .query(move |db| {
            if db.access(&source)?.approval_required {
                return Err(Error::Forbidden);
            }
            db.snapshot(&source, Some(version))
        })
        .await?;
    for file in &snapshot.files {
        s.remote.ensure(&s.store, file, None).await?;
    }
    s.query(move |db| db.fork(&name, &input)).await.map(Json)
}

pub(super) struct Scheduler {
    child: Option<Arc<crate::startup::Startup>>,
    database: Database,
    service: Service,
}

impl Scheduler {
    pub(super) fn new(database: Database, store: Store, remote: Arc<Remote>, guard: File) -> Self {
        let service = Service {
            db: Arc::new(database.worker()),
            remote,
            store,
            guard: Some(Arc::new(guard)),
        };
        Self {
            database,
            service,
            child: None,
        }
    }

    async fn write<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Database) -> m::Result<T> + Send + 'static,
    ) -> ApiResult<T> {
        let db = self.database.worker();
        let guard = self.service.guard.clone();
        Ok(tokio::task::spawn_blocking(move || {
            let _held = guard;
            f(&db)
        })
        .await
        .map_err(internal)??)
    }

    async fn execute(&self, run: pkgpod_sqlite::queue::Run) -> ApiResult<()> {
        if !run.authorized {
            return Err(Error::Forbidden.into());
        }
        if run.input.config.version != run.current {
            return Err(Error::Conflict(run.current).into());
        }
        let p = if let Some(startup) = &self.child {
            self.service.remote.approved(&run.input.url)?;
            match child::run(&startup.effective, &run).await {
                Ok(prepared) => mount_apt(prepared.map_err(upstream)?),
                // A lost pipe is not an upstream error. Leave this attempt
                // running for recovery on the next serial scheduler pass.
                Err(e) => {
                    return Err(ApiError(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "sync_pipe",
                        e.to_string(),
                    ));
                }
            }
        } else {
            prepare(&self.service, run.input.clone()).await?
        };
        self.write(move |db| db.publish_sync(&run, &p)).await
    }

    pub(super) async fn tick(&self) -> ApiResult<super::worker::Report> {
        // Ticks are serial under the scheduler lock. Recover also after
        // a transient failure recording a result in the preceding tick.
        let mut check_at = now();
        let timers = self.service.remote.calendar.events(check_at);
        let has_calendar = !timers.is_empty();
        self.write(move |db| {
            db.recover_syncs()?;
            db.schedule_calendar(&timers)
        })
        .await?;
        let mut report = super::worker::Report {
            checked: 0,
            failed: 0,
        };
        // Limit each pass and use one of two upstream slots. Interactive
        // requests can still start while a background sync is running.
        for started in 0..32 {
            let remote = &self.service.remote;
            // A previous fetch may have crossed the end of an execution
            // window. Re-evaluate before admitting the next job.
            let current = now();
            if has_calendar && current.div_euclid(60) != check_at.div_euclid(60) {
                let timers = remote.calendar.events(current);
                self.write(move |db| db.schedule_calendar(&timers)).await?;
                check_at = current;
            }
            let pressure = remote.load.status();
            if started >= pressure.limit {
                break;
            }
            let busy = pressure.constrained
                || remote.sync.available_permits() < 2
                || remote.requests.available_permits() < 3;
            if busy && started > 0 {
                break;
            }
            let Ok(_permit) = remote.sync.try_acquire() else {
                break;
            };
            let Some(run) = self.write(move |db| db.claim_sync(busy)).await? else {
                break;
            };
            report.checked += 1;
            if let Err(e) = self.execute(run.clone()).await {
                if e.1 == "sync_pipe" && run.attempt().1 < 3 {
                    return Err(e);
                }
                report.failed += 1;
                eprintln!("pkgpod: queued sync of {} failed: {}", run.input.name, e.2);
                self.write(move |db| db.fail_sync(&run, &e.2)).await?;
            }
            if busy {
                break;
            }
            tokio::task::yield_now().await;
        }
        Ok(report)
    }

    pub(super) async fn run(&self) {
        loop {
            if let Err(e) = self.tick().await {
                eprintln!("pkgpod: unable to read source schedule: {}", e.2);
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}

pub(super) async fn scheduler(app: App, guard: File) {
    let mut scheduler = Scheduler::new(app.database, app.store, app.remote, guard);
    if app.startup.effective.isolate_sync == Some(true) {
        scheduler.child = Some(app.startup)
    }
    scheduler.run().await;
}
