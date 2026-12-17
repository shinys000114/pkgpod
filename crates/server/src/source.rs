// SPDX-License-Identifier: AGPL-3.0-only
//! A source publishes a verified manifest as one generation. A mirror
//! materializes the declared bodies immediately, a proxy on first read.
mod archive;
mod remote;

use super::{
    App, Payload, Service as HttpService, Store, body,
    distribution::{admin, guide},
    error::{ApiError, ApiResult, bad, internal},
};
use axum::{Json, extract::Path, http::StatusCode};
use pkgpod_model::{self as m, Distribution, Error, Source, SourceInput};
use pkgpod_sqlite::Database;
pub(crate) use remote::Remote;
use std::{
    fs::File,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn upstream(message: impl Into<String>) -> ApiError {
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
    let input = body(input)?;
    if input.config.format == "apk" {
        let mut dest = input.config.clone();
        let archs = std::mem::take(&mut dest.architectures);
        if input.mode != "mirror"
            || !(1..=16).contains(&archs.len())
            || archs.iter().collect::<std::collections::HashSet<_>>().len() != archs.len()
            || !archs.iter().all(|a| m::valid_repo(a))
        {
            return Err(bad("Choose 1–16 distinct architectures for an APK mirror"));
        }
        guide::validate(&dest)?;
    } else {
        guide::validate(&input.config)?;
    }
    if !matches!(&*input.config.format, "files" | "rpm" | "deb" | "apk") {
        return Err(bad("This mode supports files, deb, rpm and APK mirrors"));
    }
    s.remote.approved(&input.url)?;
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
    if matches!(input.config.format.as_str(), "files" | "apk") != input.key_armor.is_empty()
        || input.key_armor.len() > 256 * 1024
    {
        return Err(bad("Provide one public key for APT or RPM only"));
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
    let base = input.config.version;
    let archive = match archive::read(s, &input).await {
        Ok(archive) => archive,
        Err(e) => {
            if base > 0 {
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
    s.query(move |db| db.sync_source(&input, &release, &archive.files, &archive.entries))
        .await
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
        Self { database, service }
    }

    pub(super) async fn tick(&self) -> ApiResult<super::worker::Report> {
        let db = self.database.clone();
        let due = tokio::task::spawn_blocking(move || db.due_sources(now()))
            .await
            .map_err(internal)??;
        let mut report = super::worker::Report {
            checked: due.len(),
            failed: 0,
        };
        for source in due {
            let mut input = source.input;
            input.config.version = source.version;
            let name = input.name.clone();
            if let Err(e) = refresh(&self.service, input).await {
                report.failed += 1;
                eprintln!("pkgpod: scheduled sync of {name} failed: {}", e.2);
            }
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
    Scheduler::new(app.database, app.store, app.remote, guard)
        .run()
        .await;
}
