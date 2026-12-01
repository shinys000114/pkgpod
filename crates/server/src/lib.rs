// SPDX-License-Identifier: AGPL-3.0-only

//! The pkgpod server: serving listeners (with host routing and protocol
//! writes), the management listener (JSON API and web console), rights,
//! signing keys and background jobs.

pub mod api;
pub mod auth;
pub mod config;
pub mod jobs;
pub mod ops;
pub mod protocols;
pub mod registry;
pub mod routes;
pub mod schema;
pub mod serving;

mod console;
mod web;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use pkgpod_base::db::Db;
use pkgpod_engine::{Engine, Kind, Plan, RepoInfo, Version};

use crate::auth::keys::Keys;
use crate::auth::{Auth, oidc};
use crate::config::Config;
use crate::jobs::{cleanup, resign};
use crate::ops::{listeners, webhooks};
use crate::protocols::conan;
use crate::serving::stats;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("authentication required")]
    Unauthorized,
    #[error(transparent)]
    Engine(#[from] pkgpod_engine::Error),
    #[error(transparent)]
    Base(#[from] pkgpod_base::Error),
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub fn status(&self) -> StatusCode {
        use pkgpod_engine::Error as E;
        match self {
            Error::Invalid(_) | Error::Engine(E::Invalid(_)) => StatusCode::BAD_REQUEST,
            Error::NotFound(_) | Error::Engine(E::NotFound(_) | E::Deleted(_)) => {
                StatusCode::NOT_FOUND
            }
            Error::Conflict(_) | Error::Engine(E::Conflict(_)) => StatusCode::CONFLICT,
            Error::Forbidden(_) => StatusCode::FORBIDDEN,
            Error::Unauthorized => StatusCode::UNAUTHORIZED,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let st = self.status();
        if st == StatusCode::INTERNAL_SERVER_ERROR {
            tracing::error!("{self}");
        }
        let mut r = (
            st,
            axum::Json(serde_json::json!({"error": self.to_string()})),
        )
            .into_response();
        if st == StatusCode::UNAUTHORIZED {
            r.headers_mut().insert(
                axum::http::header::WWW_AUTHENTICATE,
                axum::http::HeaderValue::from_static("Basic realm=\"pkgpod\""),
            );
        }
        r
    }
}

/// A plan kept for applying later.
pub struct Kept {
    pub created: i64,
    pub owner: String,
    pub plan: Plan,
}

/// What a serving request needs to know about a repository, cached per
/// engine generation.
#[derive(Clone)]
pub struct Served {
    pub repo: RepoInfo,
    pub current: Option<Version>,
}

pub struct App {
    pub cfg: Config,
    pub db: Arc<Db>,
    pub engine: Arc<Engine>,
    /// The formats compiled in, and what the server asks of each.
    pub registry: &'static registry::Registry,
    pub auth: Auth,
    pub keys: Arc<Keys>,
    pub listeners: listeners::Running,
    pub jobs: jobs::Jobs,
    pub plans: Mutex<HashMap<String, Kept>>,
    /// Conan revisions being uploaded: their files before the manifest.
    pub conan_staged: conan::Staged,
    /// The registry's uploads in progress, caches and fetches.
    pub oci: crate::protocols::oci::State,
    pub resigner: resign::Resigner,
    pub stats: stats::Stats,
    /// Trusted publishing: issuers' keys, tokens exchanged.
    pub oidc: oidc::Verifier,
    /// When this process opened the data (seconds).
    pub started: i64,
    /// Held while a repository is made or deleted, with what is dropped
    /// by its name (see `create_repo`).
    names: Mutex<()>,
    cache: Mutex<Cache>,
}

#[derive(Default)]
struct Cache {
    generation: u64,
    routes: Option<Arc<routes::Table>>,
    repos: HashMap<String, Served>,
    labels: HashMap<(String, String), Version>,
}

/// Formats compiled into this server: the registry's.
pub fn formats() -> Vec<Arc<dyn pkgpod_engine::Format>> {
    registry::get().formats()
}

impl App {
    /// Opens the database (creating it), the engine and the tables; makes
    /// the first admin if there are no users.
    pub fn open(cfg: Config) -> Result<Arc<App>> {
        if !cfg.data_dir.exists() {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o750)
                .create(&cfg.data_dir)
                .map_err(|e| Error::Invalid(format!("{}: {e}", cfg.data_dir.display())))?;
        }
        let db = Arc::new(Db::open(&cfg.db_path())?);
        schema::migrate(&db)?;
        let keys = Arc::new(Keys::new(
            db.clone(),
            &cfg.data_dir.join("keys"),
            &cfg.data_dir.join("rsa"),
        ));
        let engine = Arc::new(Engine::open(
            db.clone(),
            &cfg.default_storage(),
            formats(),
            keys.clone(),
        )?);
        let auth = Auth::new(db.clone());
        let pw = cfg.data_dir.join("admin-password");
        if auth.bootstrap(&pw)? {
            tracing::warn!(
                "created the user admin; its password is in {} (change it, then delete the file)",
                pw.display()
            );
        }
        listeners::ensure_default(&db)?;
        Ok(Arc::new(App {
            cfg,
            db,
            engine,
            registry: registry::get(),
            auth,
            keys,
            listeners: listeners::Running::default(),
            jobs: jobs::Jobs::default(),
            plans: Mutex::new(HashMap::new()),
            conan_staged: conan::Staged::default(),
            oci: crate::protocols::oci::State::new(Box::new(
                crate::protocols::oci::Registries::default(),
            )),
            resigner: resign::Resigner::default(),
            stats: stats::Stats::default(),
            oidc: oidc::Verifier::default(),
            started: pkgpod_base::now(),
            names: Mutex::new(()),
            cache: Mutex::new(Cache::default()),
        }))
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let g = self.engine.generation();
        if c.generation != g {
            *c = Cache {
                generation: g,
                ..Default::default()
            };
        }
        c
    }

    pub fn routes(&self) -> Result<Arc<routes::Table>> {
        if let Some(t) = &self.cache().routes {
            return Ok(t.clone());
        }
        let t = Arc::new(routes::Table::build(self.registry, &self.engine.repos()?));
        self.cache().routes = Some(t.clone());
        Ok(t)
    }

    /// Makes a repository (the API's create). Nothing kept by its name
    /// outside the engine is an earlier repository's of that name: what
    /// a delete of one left (a drop of it failed) is dropped first, or
    /// the repository is not made. Repositories are made and deleted one
    /// at a time, so no delete of the name comes between the two, and
    /// its "repo create" audit row comes after every row of a deleted
    /// one's delete: its Activity begins there ([`auth::Auth::audit_for`]).
    pub fn create_repo(&self, n: pkgpod_engine::NewRepo, actor: &str) -> Result<RepoInfo> {
        // Before anything is dropped by it: `*` names every repository
        // in grants.
        pkgpod_engine::check_name("repository", &n.name)?;
        let _one = self.names();
        match self.engine.repo(&n.name) {
            // Taken: what is kept is that one's, and the engine refuses.
            Ok(_) => {}
            Err(pkgpod_engine::Error::NotFound(_)) => self.forget_name(&n.name, actor)?,
            Err(e) => return Err(e.into()),
        }
        let r = self.engine.create_repo(n, actor)?;
        self.auth.audit(
            actor,
            "repo create",
            &r.name,
            &format!("{} {}", r.format, r.kind.as_str()),
        );
        Ok(r)
    }

    /// One repository made or deleted at a time.
    fn names(&self) -> std::sync::MutexGuard<'_, ()> {
        self.names.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Deletes repository `repo` (the API's delete) and drops what is
    /// kept by its name; `remove_tree`: a mirror's received tree too.
    /// Its "repo delete" audit row says what became of that tree, written
    /// before another repository of the name is made. Once the repository
    /// is gone, a drop that fails is logged: the next making of the name
    /// does it.
    pub fn delete_repo(&self, repo: &str, actor: &str, remove_tree: bool) -> Result<()> {
        let _one = self.names();
        let r = self.engine.repo(repo)?;
        self.engine.delete_repo(repo)?;
        crate::jobs::import::remove_staging(self, &r);
        if let Err(e) = self.forget_name(repo, actor) {
            tracing::warn!("{repo} deleted, but not all kept by its name was dropped: {e}");
        }
        // A mirror's received tree (perhaps an adopted multi-TB one) stays
        // unless asked for.
        let tree = r.tree_dir();
        let detail = match (r.kind, remove_tree) {
            (Kind::Mirror, false) => format!("kept {}", tree.display()),
            (Kind::Mirror, true) => {
                std::fs::remove_dir_all(&tree).map_err(|e| {
                    Error::Invalid(format!("deleted, but removing {}: {e}", tree.display()))
                })?;
                format!("removed {}", tree.display())
            }
            _ => String::new(),
        };
        self.auth.audit(actor, "repo delete", repo, &detail);
        Ok(())
    }

    /// Drops what is kept by repository name `repo` outside the engine:
    /// the formats' state, its grants, its place in publisher trust
    /// rules and in groups, its downloads, badge token and jobs. Each is
    /// tried, a failure logged; the first is returned.
    fn forget_name(&self, repo: &str, actor: &str) -> Result<()> {
        let dropped = [
            ("formats' state", crate::protocols::kv::forget(self, repo)),
            ("grants", self.auth.forget_repo(repo)),
            ("place in trust rules", oidc::forget_repo(self, repo)),
            ("downloads", self.stats.forget(self, repo)),
            ("badge token", crate::serving::badge::drop_token(self, repo)),
            ("place in groups", self.leave_groups(repo, actor)),
            ("jobs", jobs::forget(self, repo)),
        ];
        let mut first = None;
        for (what, r) in dropped {
            if let Err(e) = r {
                tracing::warn!("{repo}: dropping its {what}: {e}");
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// Takes `repo` out of every group that lists it.
    fn leave_groups(&self, repo: &str, actor: &str) -> Result<()> {
        for g in self.engine.repos()? {
            let ms = g.setting_list("members");
            if g.kind == Kind::Group && ms.iter().any(|m| m == repo) {
                let left: Vec<String> = ms.into_iter().filter(|m| m != repo).collect();
                self.engine
                    .update_settings(&g.name, &serde_json::json!({"members": left}))?;
                self.auth
                    .audit(actor, "repo settings", &g.name, &member_deleted(repo));
            }
        }
        Ok(())
    }

    pub fn served(&self, repo: &str) -> Result<Served> {
        if let Some(s) = self.cache().repos.get(repo) {
            return Ok(s.clone());
        }
        let r = self.engine.repo(repo)?;
        let s = Served {
            current: self.engine.current(&r)?,
            repo: r,
        };
        self.cache().repos.insert(repo.to_string(), s.clone());
        Ok(s)
    }

    pub fn labelled(&self, repo: &str, label: &str) -> Result<Version> {
        let k = (repo.to_string(), label.to_string());
        if let Some(v) = self.cache().labels.get(&k) {
            return Ok(v.clone());
        }
        let v = self.engine.resolve(repo, label)?;
        self.cache().labels.insert(k, v.clone());
        Ok(v)
    }

    /// Keeps a plan for an hour; returns its id.
    pub fn keep_plan(&self, owner: &str, plan: Plan) -> String {
        let id = pkgpod_base::random_hex(12);
        let now = pkgpod_base::now();
        let mut p = self.plans.lock().unwrap_or_else(|e| e.into_inner());
        p.retain(|_, k| k.created > now - 3600);
        p.insert(
            id.clone(),
            Kept {
                created: now,
                owner: owner.to_string(),
                plan,
            },
        );
        id
    }

    pub fn take_plan(&self, id: &str, owner: &str) -> Result<Plan> {
        let mut p = self.plans.lock().unwrap_or_else(|e| e.into_inner());
        match p.get(id) {
            Some(k) if k.owner == owner => Ok(p.remove(id).expect("present").plan),
            Some(_) => Err(Error::Forbidden("that plan is someone else's".into())),
            None => Err(Error::NotFound(format!(
                "no plan {id} (plans are kept for an hour)"
            ))),
        }
    }
}

/// The detail of a group's "repo settings" audit row that says member
/// `repo` was taken out as it was deleted.
fn member_deleted(repo: &str) -> String {
    format!("member {repo} deleted")
}

/// The member a [`member_deleted`] detail names.
pub(crate) fn deleted_member(detail: &str) -> Option<&str> {
    detail.strip_prefix("member ")?.strip_suffix(" deleted")
}

/// Runs the server until SIGINT or SIGTERM: the management listener, the
/// serving listeners in the database, and the background jobs.
pub async fn run(app: Arc<App>) -> Result<(), String> {
    // One server per data directory: a second would take the first's
    // running jobs for ones a stop left. Held until this returns.
    let lock = lock_data_dir(&app.cfg.data_dir)?;
    // Only the running server owns jobs: admin commands open the same
    // database while a server runs.
    jobs::recover(&app.db).map_err(|e| e.to_string())?;
    jobs::remove_leftovers(&app);
    listeners::reconcile(&app);
    let sched = jobs::scheduler(app.clone());
    let counts = stats::writer(app.clone());
    let failed = auth::failed_writer(app.clone());
    let hooks = webhooks::worker(app.clone());
    let gc = {
        let app = app.clone();
        tokio::spawn(async move {
            // Daily, the first time an hour after start.
            let mut every = tokio::time::interval_at(
                tokio::time::Instant::now() + Duration::from_secs(3600),
                Duration::from_secs(86400),
            );
            loop {
                every.tick().await;
                // Cleanup rules first: what they remove goes with the
                // versions retention lets go.
                let app2 = app.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    cleanup::daily(&app2);
                })
                .await;
                let e = app.engine.clone();
                match tokio::task::spawn_blocking(move || e.gc(Duration::from_secs(86400), false))
                    .await
                {
                    Ok(Ok(r)) => {
                        tracing::info!(
                            "gc: {} versions, {} objects, {} blobs ({} bytes) removed",
                            r.versions,
                            r.objects,
                            r.blobs,
                            r.bytes
                        );
                        app.auth.audit(
                            "pkgpod",
                            "gc",
                            "",
                            &format!("daily: {} blobs, {} bytes", r.blobs, r.bytes),
                        );
                    }
                    Ok(Err(e)) => tracing::error!("gc: {e}"),
                    Err(e) => tracing::error!("gc: {e}"),
                }
            }
        })
    };
    let mgmt = web::router(app.clone());
    let addr = app.cfg.listen.clone();
    let tls = match (&app.cfg.tls_cert, &app.cfg.tls_key) {
        (Some(c), Some(k)) => Some(listeners::tls_acceptor(c, k)?),
        (None, None) => None,
        _ => {
            return Err(
                "tls_cert and tls_key go together: set both in the configuration file, or neither"
                    .into(),
            );
        }
    };
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    tracing::info!("pkgpod {}: management on {addr}", pkgpod_base::version());
    let mut mgmt = tokio::spawn(async move {
        listeners::serve_router("management: console and API", &addr, tls, mgmt, stop_rx).await
    });
    tokio::select! {
        r = &mut mgmt => {
            // The management listener could not start (or failed).
            listeners::stop_all(&app);
            app.jobs.cancel_all();
            jobs_end(&app, JOBS_STOP).await;
            drop(lock);
            return r.unwrap_or_else(|e| Err(e.to_string()));
        }
        _ = shutdown_signal() => {}
    }
    // Every listener at once: no new connections, idle ones closed, the
    // requests in flight (a large download, say) answered, up to DRAIN.
    tracing::info!(
        "stopping: answering the requests in flight (at most {}s)",
        DRAIN.as_secs()
    );
    let _ = stop_tx.send(true);
    let serving = listeners::stop_all(&app);
    app.jobs.cancel_all();
    sched.abort();
    gc.abort();
    hooks.abort();
    // Meanwhile the jobs stop (a sync's rsync with it), up to JOBS_STOP:
    // a job left running dies with the process, its rsync orphaned.
    let (drained, ()) = tokio::join!(
        tokio::time::timeout(DRAIN, async move {
            let r = mgmt.await;
            for h in serving {
                let _ = h.await;
            }
            r
        }),
        jobs_end(&app, JOBS_STOP)
    );
    // The downloads counted last.
    counts.abort();
    let app2 = app.clone();
    if let Ok(Err(e)) = tokio::task::spawn_blocking(move || app2.stats.flush(&app2)).await {
        tracing::warn!("download counts: {e}");
    }
    // And the failed logins (a burst cut by the stop among them).
    failed.abort();
    let app2 = app.clone();
    let _ = tokio::task::spawn_blocking(move || app2.auth.flush_failed()).await;
    drop(lock);
    match drained {
        Ok(r) => r.unwrap_or_else(|e| Err(e.to_string())),
        Err(_) => {
            tracing::warn!(
                "stopping: requests still in flight after {}s are cut",
                DRAIN.as_secs()
            );
            Ok(())
        }
    }
}

/// How long a stopping server answers the requests in flight.
pub const DRAIN: Duration = Duration::from_secs(30);

/// How long a stopping server waits for the jobs it cancelled to end:
/// a sync's rsync gets SIGTERM, and SIGKILL 5s later, well within it.
pub const JOBS_STOP: Duration = Duration::from_secs(10);

/// Waits for the cancelled jobs to end, up to `within`; those still
/// running then are recorded as stopped by the server.
async fn jobs_end(app: &Arc<App>, within: Duration) {
    if app.jobs.idle() {
        return;
    }
    tracing::info!(
        "stopping: waiting for the running jobs to stop (at most {}s)",
        within.as_secs()
    );
    let t = tokio::time::Instant::now();
    while !app.jobs.idle() {
        if t.elapsed() >= within {
            let app = app.clone();
            let _ = tokio::task::spawn_blocking(move || jobs::stopped(&app)).await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Takes `<data_dir>/pkgpod.lock`, an exclusive lock held while the file
/// is open, with the pid in it; refused while another server (or an
/// import) has it.
pub fn lock_data_dir(data_dir: &std::path::Path) -> Result<std::fs::File, String> {
    use std::io::{Read, Seek, Write};
    let p = data_dir.join("pkgpod.lock");
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&p)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    match rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {}
        Err(rustix::io::Errno::WOULDBLOCK) => {
            let mut pid = String::new();
            let _ = f.read_to_string(&mut pid);
            return Err(format!(
                "another pkgpod (pid {}) has the data directory {}",
                pid.trim(),
                data_dir.display()
            ));
        }
        Err(e) => return Err(format!("{}: {e}", p.display())),
    }
    let _ = f.set_len(0);
    let _ = f.rewind();
    let _ = writeln!(f, "{}", std::process::id());
    Ok(f)
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {},
        _ = term.recv() => {},
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    use pkgpod_engine::NewRepo;
    use pkgpod_proto::host::Host;
    use serde_json::json;

    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    async fn a_job_that_does_not_stop_in_time_is_recorded_stopped() {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        let r = RepoInfo {
            id: 1,
            name: "m".into(),
            format: "files".into(),
            kind: pkgpod_engine::Kind::Mirror,
            storage: "main".into(),
            storage_path: Default::default(),
            settings: serde_json::json!({}),
            current: None,
            created: 0,
        };
        // Work that does not look at its cancel flag.
        let go_on = Arc::new(AtomicBool::new(false));
        let go = go_on.clone();
        let id = jobs::start(
            &app,
            r,
            "test",
            "ann",
            Box::new(move |_, _, _, _| {
                while !go.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok((true, "done".into(), serde_json::Value::Null))
            }),
        )
        .unwrap();
        app.jobs.cancel_all();
        let t = std::time::Instant::now();
        jobs_end(&app, Duration::from_millis(300)).await;
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        let j = jobs::get(&app.db, id).unwrap();
        assert_eq!(
            (j.state.as_str(), j.summary.as_str(), j.finished.is_some()),
            ("cancelled", "the server stopped", true)
        );
        go_on.store(true, Ordering::Relaxed);
        while !app.jobs.idle() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn new(name: &str, kind: Kind, settings: serde_json::Value) -> NewRepo {
        NewRepo {
            name: name.into(),
            format: "files".into(),
            kind,
            storage: None,
            settings,
        }
    }

    /// `hello`, and all that is kept by its name: dev's grant, the group
    /// `all` listing it, a publisher trust rule, a badge token, downloads,
    /// a format's state and a job.
    fn hello_and_its_own(app: &App) -> RepoInfo {
        let r = app
            .create_repo(new("hello", Kind::Hosted, json!({})), "test")
            .unwrap();
        app.create_repo(
            new("all", Kind::Group, json!({"members": ["hello"]})),
            "test",
        )
        .unwrap();
        app.auth.create_user("dev", "dev-password", false).unwrap();
        app.auth
            .grant("hello", "user:dev", auth::Role::Write)
            .unwrap();
        app.kv("files", &r).put("hello", b"").unwrap();
        crate::serving::badge::new_token(app, "hello").unwrap();
        app.db
            .write(|tx| {
                tx.execute_batch(
                    "INSERT INTO trust_rules (name, issuer, audience, claims, user, repos,
                       write, minutes, created)
                       VALUES ('rel', 'http://127.0.0.1:1', 'pkgpod',
                         '{\"repository\":\"acme/hello\"}', NULL, '[\"hello\"]', 1, 30, 0);
                     INSERT INTO downloads (repo, day, name, version, n)
                       VALUES ('hello', 1, 'hello', '1.0.0', 3);
                     INSERT INTO jobs (repo, kind, state, actor, created)
                       VALUES ('hello', 'import', 'ok', 'test', 0);",
                )
            })
            .unwrap();
        assert_eq!(kept(app), [1; 7]);
        r
    }

    /// What is kept by `hello`'s name: its grants, the trust rules naming
    /// it, its badge token, downloads and formats' state, the groups
    /// listing it, its jobs.
    fn kept(app: &App) -> [i64; 7] {
        let [a, b, c, d, e, f] = app
            .db
            .read(|c| {
                c.query_row(
                    "SELECT (SELECT count(*) FROM grants WHERE repo = 'hello'),
                       (SELECT count(*) FROM trust_rules WHERE repos LIKE '%\"hello\"%'),
                       (SELECT count(*) FROM badge_tokens WHERE repo = 'hello'),
                       (SELECT count(*) FROM downloads WHERE repo = 'hello'),
                       (SELECT count(*) FROM format_state WHERE repo = 'hello'),
                       (SELECT count(*) FROM jobs WHERE repo = 'hello')",
                    [],
                    |r| {
                        Ok([
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ])
                    },
                )
            })
            .unwrap();
        let groups = app
            .engine
            .repos()
            .unwrap()
            .iter()
            .filter(|g| g.setting_list("members").iter().any(|m| m == "hello"))
            .count() as i64;
        [a, b, c, d, e, groups, f]
    }

    /// A create of a name whose delete is under way (its repository is
    /// gone, nothing kept by its name dropped yet) waits for that delete:
    /// it then drops what the delete could not, here all of it.
    #[test]
    fn a_create_waits_for_a_deleted_repositorys_delete() {
        let (_d, app) = crate::serving::proxy::tests::app();
        hello_and_its_own(&app);
        let delete = app.names();
        app.engine.delete_repo("hello").unwrap();
        let (tx, rx) = mpsc::channel();
        let a = app.clone();
        let t = std::thread::spawn(move || {
            tx.send(a.create_repo(new("hello", Kind::Hosted, json!({})), "test"))
                .unwrap()
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "hello made again during its delete"
        );
        drop(delete);
        let made = rx.recv().unwrap().unwrap();
        t.join().unwrap();
        assert_eq!(kept(&app), [0; 7], "the deleted hello's");
        assert!(!app.kv("files", &made).has("hello"));
    }

    /// A delete waits for a create of its name under way: one that found
    /// the name taken, and so dropped nothing, would otherwise make its
    /// repository after the delete, with what the deleted one left. Here
    /// the create is refused (hello is there), then the delete drops all.
    #[test]
    fn a_delete_waits_for_a_create_under_way_of_a_deleted_repositorys_name() {
        let (_d, app) = crate::serving::proxy::tests::app();
        hello_and_its_own(&app);
        let create = app.names();
        let (tx, rx) = mpsc::channel();
        let a = app.clone();
        let t = std::thread::spawn(move || tx.send(a.delete_repo("hello", "test", false)).unwrap());
        assert!(
            rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "hello deleted during a create of its name"
        );
        assert!(
            app.engine
                .create_repo(new("hello", Kind::Hosted, json!({})), "test")
                .is_err(),
            "hello is there"
        );
        drop(create);
        rx.recv().unwrap().unwrap();
        t.join().unwrap();
        assert!(app.engine.repo("hello").is_err());
        assert_eq!(kept(&app), [0; 7]);
    }

    /// A delete tries every drop, though one fails (here its grants'):
    /// the repository is deleted, and what it left is dropped before one
    /// of its name is made, which is refused while that cannot be done.
    #[test]
    fn what_a_deleted_repository_left_failing_to_drop_is_not_a_new_ones() {
        let (_d, app) = crate::serving::proxy::tests::app();
        hello_and_its_own(&app);
        let keep_grants = |on: bool| {
            app.db
                .write(|tx| {
                    tx.execute_batch(if on {
                        "CREATE TRIGGER keep_grants BEFORE DELETE ON grants
                         BEGIN SELECT RAISE(ABORT, 'grants kept'); END;"
                    } else {
                        "DROP TRIGGER keep_grants"
                    })
                })
                .unwrap()
        };
        keep_grants(true);
        let deleted = app.delete_repo("hello", "test", false);
        assert!(app.engine.repo("hello").is_err(), "hello is deleted");
        assert!(
            app.create_repo(new("hello", Kind::Hosted, json!({})), "test")
                .is_err(),
            "hello made again with the deleted one's grant"
        );
        assert!(app.engine.repo("hello").is_err());
        assert_eq!(kept(&app), [1, 0, 0, 0, 0, 0, 0], "the rest dropped");
        keep_grants(false);
        let made = app
            .create_repo(new("hello", Kind::Hosted, json!({})), "test")
            .unwrap();
        assert_eq!(kept(&app), [0; 7], "the deleted hello's");
        assert!(!app.kv("files", &made).has("hello"));
        assert!(deleted.is_ok(), "{deleted:?}: hello is deleted");
    }

    /// Making a name that is taken, or that is no repository's (`*` is
    /// every repository's grant), drops nothing.
    #[test]
    fn a_create_refused_drops_nothing_of_a_live_repository() {
        let (_d, app) = crate::serving::proxy::tests::app();
        hello_and_its_own(&app);
        app.auth.grant("*", "user:dev", auth::Role::Read).unwrap();
        for name in ["hello", "*"] {
            assert!(
                app.create_repo(new(name, Kind::Hosted, json!({})), "test")
                    .is_err(),
                "{name}"
            );
        }
        assert_eq!(kept(&app), [1; 7], "hello's own");
        assert_eq!(app.auth.grants(Some("*")).unwrap().len(), 1);
    }
}
