// SPDX-License-Identifier: AGPL-3.0-only

//! The pkgpod server: serving listeners (with host routing and protocol
//! writes), the management listener (JSON API and web console), rights,
//! signing keys and background jobs.

pub mod api;
pub mod auth;
pub mod checks;
pub mod classes;
pub mod config;
// Lane d (P10b): confirming what cannot be undone.
pub mod destroy;
pub mod fetch;
pub mod hooks;
pub mod jobs;
pub mod mfa;
pub mod ops;
// Lane s (P11a): the upstreams a new repository may start from.
pub mod presets;
pub mod protocols;
pub mod registry;
pub mod routes;
pub mod schema;
pub mod serving;
pub mod sso;

mod console;
pub(crate) mod envelope;
mod web;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use pkgpod_base::db::Db;
use pkgpod_engine::{Engine, Kind, Leave, Plan, RepoInfo, Version};

use crate::auth::keys::Keys;
use crate::auth::{Auth, oidc};
use crate::config::Config;
use crate::jobs::resign;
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
    /// A field of the request that is not as it must be: a 400 that
    /// names it ([`Error::field`]).
    #[error("{message}")]
    Field { field: String, message: String },
    #[error("authentication required")]
    Unauthorized,
    /// A password that is wrong: a 401, answered once the wait the
    /// failures before it ask for has passed
    /// ([`auth::lockout::after_delay`]).
    #[error("authentication required")]
    LoginFailed(std::time::Duration),
    /// Logins locked after too many failures: a 429 that says the
    /// seconds left in Retry-After.
    #[error("too many failed logins: try again in {} minutes", .0.div_ceil(60))]
    LoginLocked(u64),
    /// A right password of a user who signs in in two steps (or must
    /// turn that on first), given where only one is asked (HTTP Basic):
    /// a 401, code `token_required`.
    #[error(
        "This account signs in in two steps or at a directory: use a token instead of the password."
    )]
    TokenRequired,
    /// A second step missing or wrong: a 401, code `second_factor`,
    /// answered as a wrong password is ([`auth::lockout::after_delay`]).
    #[error("Enter the code from your authenticator app or a recovery code.")]
    SecondFactor(std::time::Duration),
    /// A right password of a user who must turn two-step sign-in on
    /// first (the server's `two_factor`): a 403, code
    /// `second_factor_setup`.
    #[error("Turn on two-step sign-in in the console first.")]
    SecondFactorSetup,
    /// Lane d (P10b): a call that cannot be undone, made without the
    /// id its first answer gives: a 428, code `confirm_required`, with
    /// what it would lose and that id ([`destroy`]).
    #[error("{message}")]
    ConfirmRequired {
        message: String,
        /// What it loses, in a sentence (the console's words).
        said: String,
        loss: Box<serde_json::Value>,
        confirm: String,
    },
    /// Lane d (P10b): what cannot be undone, by a caller without the
    /// right to it: a 403, code `destroy_required` ([`destroy`]).
    #[error("{0}")]
    DestroyRequired(String),
    /// Lane s (P11a): a change made from a list that is not the one
    /// stored now: a 409 that names the field and gives the list as it
    /// is now (`current`), nothing changed.
    #[error("{message}")]
    Stale {
        field: String,
        message: String,
        current: Vec<String>,
    },
    #[error(transparent)]
    Engine(#[from] pkgpod_engine::Error),
    #[error(transparent)]
    Base(#[from] pkgpod_base::Error),
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    /// A body not stored: the client's fault, or the store's (logged
    /// where it failed; its words name no path).
    #[error(transparent)]
    Store(#[from] pkgpod_proto::StoreError),
    /// A blocking task that panicked (or was cancelled): the server's
    /// failure, logged whole where it is answered, and answered in
    /// fixed words, never in the panic's.
    #[error("a task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
    /// New bytes refused: the disk of `what` (a storage, or the data
    /// directory) is `used` percent full, at or past `limit`
    /// (`disk_refuse_percent`, [`ops::disk`]). A 507, code `disk_full`,
    /// told in these words, which name no path.
    #[error("the disk of {what} is {used}% full: the server takes no new bytes from {limit}%")]
    Full { what: String, used: u8, limit: u8 },
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub fn status(&self) -> StatusCode {
        use pkgpod_engine::Error as E;
        match self {
            Error::Invalid(_) | Error::Field { .. } | Error::Engine(E::Invalid(_)) => {
                StatusCode::BAD_REQUEST
            }
            Error::NotFound(_) | Error::Engine(E::NotFound(_) | E::Deleted(_)) => {
                StatusCode::NOT_FOUND
            }
            Error::Conflict(_) | Error::Engine(E::Conflict(_)) | Error::Stale { .. } => {
                StatusCode::CONFLICT
            }
            Error::Engine(E::Precondition(_)) => StatusCode::PRECONDITION_FAILED,
            Error::Forbidden(_) | Error::SecondFactorSetup | Error::DestroyRequired(_) => {
                StatusCode::FORBIDDEN
            }
            Error::Unauthorized
            | Error::LoginFailed(_)
            | Error::TokenRequired
            | Error::SecondFactor(_) => StatusCode::UNAUTHORIZED,
            Error::LoginLocked(_) => StatusCode::TOO_MANY_REQUESTS,
            Error::ConfirmRequired { .. } => StatusCode::PRECONDITION_REQUIRED,
            Error::Engine(E::Offline(_)) => StatusCode::SERVICE_UNAVAILABLE,
            Error::Store(e) => e.status(),
            Error::Engine(e) if e.full() => StatusCode::INSUFFICIENT_STORAGE,
            Error::Base(e) if e.full() => StatusCode::INSUFFICIENT_STORAGE,
            Error::Db(e) if pkgpod_base::db_full(e) => StatusCode::INSUFFICIENT_STORAGE,
            Error::Full { .. } => StatusCode::INSUFFICIENT_STORAGE,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// What a client is told of it. The server's own failures (a 5xx)
    /// may name its files (an I/O error's path), so they are told in
    /// fixed words ([`pkgpod_proto::Failed`]) and logged where they are
    /// answered; a store's says what failed and names no path, and a
    /// disk too full how full and the threshold. The client's are told
    /// in their own words.
    pub fn told(&self) -> String {
        let st = self.status();
        match self {
            Error::Store(e) => e.to_string(),
            Error::Full { .. } => self.to_string(),
            Error::Engine(pkgpod_engine::Error::Quota(_)) => self.to_string(),
            Error::Engine(pkgpod_engine::Error::Offline(_)) => api::storages::OFFLINE.to_string(),
            _ if st.is_server_error() => pkgpod_proto::Failed {
                full: st == StatusCode::INSUFFICIENT_STORAGE,
            }
            .to_string(),
            _ => self.to_string(),
        }
    }
}

impl Error {
    /// Field `field` of the request at fault, as `why` says.
    pub fn field(field: &str, why: impl std::fmt::Display) -> Error {
        Error::Field {
            field: field.to_string(),
            message: why.to_string(),
        }
    }

    /// The word a client tells it by: `disk_full` for a disk too full
    /// ([`Error::Full`]), the two-step sign-in's own, else its status's
    /// (`envelope::code_of`).
    pub fn code(&self) -> &'static str {
        match self {
            Error::Full { .. } => envelope::DISK_FULL,
            Error::Engine(pkgpod_engine::Error::Quota(_)) => envelope::QUOTA_EXCEEDED,
            Error::TokenRequired => envelope::TOKEN_REQUIRED,
            Error::SecondFactor(_) => envelope::SECOND_FACTOR,
            Error::SecondFactorSetup => envelope::SECOND_FACTOR_SETUP,
            Error::ConfirmRequired { .. } => envelope::CONFIRM_REQUIRED,
            Error::DestroyRequired(_) => envelope::DESTROY_REQUIRED,
            _ => envelope::code_of(self.status()),
        }
    }
}

/// The error's envelope (`envelope::answer`): its words as
/// [`Error::told`] has them, logged with its id, the server's own
/// failure whole (a store's was logged where it failed).
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let st = self.status();
        let told = self.told();
        let logged = if st.is_server_error() && !matches!(self, Error::Store(_)) {
            self.to_string()
        } else {
            told.clone()
        };
        let field = match &self {
            Error::Field { field, .. } => Some(field.as_str()),
            _ => None,
        };
        let mut r = match &self {
            Error::ConfirmRequired { loss, confirm, .. } => {
                let extra = serde_json::json!({"loss": loss, "confirm": confirm});
                envelope::answer_with(st, self.code(), &told, &logged, extra)
            }
            Error::Stale { field, current, .. } => {
                let extra = serde_json::json!({"field": field, "current": current});
                envelope::answer_with(st, self.code(), &told, &logged, extra)
            }
            _ => envelope::answer(st, self.code(), &told, field, &logged),
        };
        if st == StatusCode::UNAUTHORIZED {
            r.headers_mut().insert(
                axum::http::header::WWW_AUTHENTICATE,
                axum::http::HeaderValue::from_static("Basic realm=\"pkgpod\""),
            );
        }
        if let Error::LoginLocked(secs) = self {
            r.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, secs.into());
        }
        if ops::quota::is_refusal(&self) {
            r.extensions_mut().insert(ops::quota::Refused);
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
    /// The registry's uploads in progress and caches.
    pub oci: crate::protocols::oci::State,
    /// OCI proxies' upstream registries, as its fetches ask them.
    pub(crate) oci_upstreams: crate::protocols::oci::Upstreams,
    /// What proxies fetch from their upstreams, stopped as the server
    /// stops ([`run`]).
    pub fetch: fetch::Coordinator,
    /// How proxies' upstreams answered lately, in memory alone.
    pub(crate) upstreams: serving::health::Health,
    pub resigner: resign::Resigner,
    pub stats: stats::Stats,
    /// Trusted publishing: issuers' keys, tokens exchanged.
    pub oidc: oidc::Verifier,
    /// How full the disks it writes to are ([`ops::disk`]).
    pub disk: ops::disk::Disks,
    /// The files of uploads being checked by hooks now
    /// ([`hooks::gate`]).
    pub hook_files: hooks::gate::Checking,
    /// The requests the listeners take at once ([`ops::limit`]).
    pub limits: ops::limit::Limits,
    /// The storages' read caches on a faster disk ([`ops::cache`]).
    pub read_cache: ops::cache::ReadCache,
    /// What readyz found, on every listener, kept a second
    /// ([`ops::health`]).
    pub(crate) ready: ops::health::Kept,
    /// Whether the server is stopping ([`run`]): it is then not ready
    /// ([`ops::health`]).
    stopping: std::sync::atomic::AtomicBool,
    /// What fetches from elsewhere go out by, and its generation
    /// ([`App::egress_now`]).
    egress: RwLock<(u64, Arc<pkgpod_net::Egress>)>,
    /// The key upstream secrets are sealed with, once read or made
    /// ([`auth::seal`]).
    seal: Mutex<Option<Arc<auth::seal::Seal>>>,
    /// When this process opened the data (seconds).
    pub started: i64,
    /// Repositories' names: held alone while a repository is made or
    /// deleted, with what is dropped by its name (see `create_repo`), and
    /// shared from a check of a caller's rights on a repository by its
    /// name through what the rights allow ([`App::hold_names`]).
    names: RwLock<()>,
    /// Repositories whose settings a change holds, and the wake of the
    /// changes waiting for one ([`App::hold_settings`]).
    changing: (Mutex<HashSet<String>>, Condvar),
    cache: Mutex<Cache>,
    /// What repositories withhold (states, redactions), as last read
    /// ([`serving::withheld`]).
    pub(crate) withheld: serving::withheld::Kept,
    // Lane w (P9f): who publishes a name, kept.
    /// Raised as a package name is claimed or released, or taken in by
    /// an import ([`App::names_changed`]): what [`App::published_here`]
    /// kept before is read again.
    names_gen: std::sync::atomic::AtomicU64,
    /// The packages proxies saw by their pinned files, written
    /// ([`serving::cooldown::saw_name`]).
    pub(crate) pinned: serving::cooldown::Pinned,
    /// Lane d (P10b): repositories' quotas ([`ops::quota`]).
    pub quota: ops::quota::Quotas,
    /// Lane d (P10b): the confirm ids given ([`destroy`]).
    pub confirms: destroy::Confirms,
    /// Lane s (P11a): the address checks running
    /// ([`api::addresses`]).
    pub(crate) address_checks: api::addresses::Checks,
    /// Tests: called with a repository's name once a caller's rights on
    /// it are found enough ([`App::repo_for`]), before what they allow.
    #[cfg(test)]
    checked: Mutex<Option<Checked>>,
    /// Tests: called with a repository's name once a request's change of
    /// it is made, before its row is written ([`App::after_change`]).
    #[cfg(test)]
    changed: Mutex<Option<Checked>>,
    /// Tests: called with a repository's name once a change of its
    /// settings has read what it changes, before it writes
    /// ([`App::before_settings_write`]); with "" for the server's
    /// settings, in the write's transaction ([`api::settings_edit`]).
    #[cfg(test)]
    settings_read: Mutex<Option<Checked>>,
    /// Tests: called with a repository's name when a change of its
    /// settings waits for another's ([`App::hold_settings`]), with the
    /// held ones locked.
    #[cfg(test)]
    settings_waits: Mutex<Option<Checked>>,
    /// Tests: called with a repository's name ("" for the routes, a
    /// package's key for who publishes it) once what the cache is to
    /// keep of it is read, before it is kept ([`App::keep`]).
    #[cfg(test)]
    cache_read: Mutex<Option<Checked>>,
}

#[cfg(test)]
type Checked = Arc<dyn Fn(&str) + Send + Sync>;

/// Repositories' names held as they are ([`App::hold_names`]): what
/// needs no repository made or deleted meanwhile takes it, as a job's
/// start ([`jobs::start`]).
pub struct Names<'a> {
    _held: RwLockReadGuard<'a, ()>,
}

/// A repository's settings held by one change ([`App::hold_settings`]).
pub struct SettingsHeld<'a> {
    app: &'a App,
    repo: String,
}

impl Drop for SettingsHeld<'_> {
    fn drop(&mut self) {
        let (held, freed) = &self.app.changing;
        held.lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.repo);
        freed.notify_all();
    }
}

/// What serving requests looked up, of one generation of the engine's
/// (emptied when it changes: [`App::cache`]); what a read found is kept
/// only if the generation did not change while it read ([`App::keep`]).
#[derive(Default)]
struct Cache {
    generation: u64,
    routes: Option<Arc<routes::Table>>,
    repos: HashMap<String, Served>,
    labels: HashMap<(String, String), Version>,
    /// Lane w (P9f): the repositories that publish a package, by its
    /// format and key ([`App::published_here`]).
    published: HashMap<(String, String), Publishers>,
}

/// The repositories that publish a package, with [`App::names_gen`] as
/// they were read: good while it is the same.
struct Publishers {
    at: u64,
    by: Arc<Vec<String>>,
}

/// How many packages' publishers the cache keeps at most: it forgets
/// them all past that (a proxy asked for many names).
const PUBLISHED_KEPT: usize = 4096;

/// Formats compiled into this server: the registry's.
pub fn formats() -> Vec<Arc<dyn pkgpod_engine::Format>> {
    registry::get().formats()
}

impl App {
    /// Opens the database (creating it), the engine and the tables; makes
    /// the first admin if there are no users.
    pub fn open(cfg: Config) -> Result<Arc<App>> {
        App::open_as(cfg, None)
    }

    /// [`App::open`], its authenticator codes checked by `totp` (a
    /// test's double).
    #[cfg(test)]
    pub(crate) fn open_with_totp(cfg: Config, totp: auth::TotpCheck) -> Result<Arc<App>> {
        App::open_as(cfg, Some(totp))
    }

    fn open_as(cfg: Config, totp: Option<auth::TotpCheck>) -> Result<Arc<App>> {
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
        let mut auth = Auth::new(db.clone());
        if let Some(f) = totp {
            auth.totp_check = f;
        }
        let pw = cfg.data_dir.join("admin-password");
        auth.admin_file = Some(pw.clone());
        if auth.bootstrap(&pw)? {
            tracing::warn!(
                "created the user admin; its password is in {} (change it: the file goes then)",
                pw.display()
            );
        }
        listeners::ensure_default(&db)?;
        let egress = crate::ops::egress::load(&db)?;
        let last_seq = engine.cache_last_seq()?;
        let limits = ops::limit::Limits::new(&db);
        let app = Arc::new_cyclic(|me: &std::sync::Weak<App>| App {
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
            oci: Default::default(),
            oci_upstreams: Default::default(),
            fetch: fetch::Coordinator::wired(me.clone(), last_seq),
            upstreams: Default::default(),
            resigner: resign::Resigner::default(),
            stats: stats::Stats::default(),
            oidc: oidc::Verifier::default(),
            disk: ops::disk::Disks::default(),
            hook_files: Default::default(),
            limits,
            read_cache: Default::default(),
            ready: Default::default(),
            stopping: Default::default(),
            egress: RwLock::new((0, Arc::new(egress))),
            seal: Mutex::new(None),
            started: pkgpod_base::now(),
            names: RwLock::new(()),
            changing: (Mutex::new(HashSet::new()), Condvar::new()),
            cache: Mutex::new(Cache::default()),
            withheld: Default::default(),
            names_gen: Default::default(),
            pinned: Default::default(),
            quota: Default::default(),
            confirms: Default::default(),
            address_checks: Default::default(),
            #[cfg(test)]
            checked: Mutex::new(None),
            #[cfg(test)]
            changed: Mutex::new(None),
            #[cfg(test)]
            settings_read: Mutex::new(None),
            #[cfg(test)]
            settings_waits: Mutex::new(None),
            #[cfg(test)]
            cache_read: Mutex::new(None),
        });
        // A client's upload to a repository with checks before
        // publishing goes through its hooks.
        app.engine.set_gate(Arc::new(hooks::gate::HookGate {
            app: Arc::downgrade(&app),
        }));
        // What a commit adds to a repository with a quota is told.
        app.engine
            .set_quota_watch(Arc::new(ops::quota::Watch(Arc::downgrade(&app))));
        Ok(app)
    }

    /// What fetches from elsewhere go out by: the one Egress, made from
    /// the server settings `upstream_allow` and `egress_proxy`
    /// ([`ops::egress`]) as the data is opened and each time one of them
    /// is set.
    pub fn egress(&self) -> Arc<pkgpod_net::Egress> {
        self.egress_now().1
    }

    /// [`App::egress`] and its generation, raised each time it is made
    /// again: what was made of an older one (a client) is to be made
    /// again of this one.
    pub fn egress_now(&self) -> (u64, Arc<pkgpod_net::Egress>) {
        let e = self.egress.read().unwrap_or_else(|e| e.into_inner());
        (e.0, e.1.clone())
    }

    /// Makes [`App::egress`] again of the settings stored now, after a
    /// change of them is written. They are read under its lock: of two
    /// changes, what the later one reads holds both.
    pub(crate) fn egress_changed(&self) -> Result<()> {
        let mut e = self.egress.write().unwrap_or_else(|e| e.into_inner());
        let made = Arc::new(ops::egress::load(&self.db)?);
        *e = (e.0 + 1, made);
        Ok(())
    }

    /// Whether the serving listeners are busy, using more than half
    /// their limit of requests at once (`max_requests`; never without
    /// one): what runs in the background and may wait (a scrub) rests
    /// while they are.
    pub fn busy(&self) -> bool {
        self.limits.busy()
    }

    /// Whether the server is stopping: told SIGINT or SIGTERM, it
    /// answers the requests in flight and takes no more ([`run`]).
    pub fn stopping(&self) -> bool {
        self.stopping.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The cache, of the engine's generation now.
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

    /// Keeps in the cache, by `put`, what was read from the engine since
    /// generation `g` began ([`Cache::generation`] as the read started):
    /// only if the generation is still `g`. A change bumps the generation
    /// once it is written, so what a read found before a write it missed
    /// is never kept for the generation after that write.
    fn keep(&self, g: u64, what: &str, put: impl FnOnce(&mut Cache)) {
        #[cfg(test)]
        {
            let f = self
                .cache_read
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(f) = f {
                f(what)
            }
        }
        #[cfg(not(test))]
        let _ = what;
        let mut c = self.cache();
        if c.generation == g {
            put(&mut c)
        }
    }

    pub fn routes(&self) -> Result<Arc<routes::Table>> {
        let g = {
            let c = self.cache();
            if let Some(t) = &c.routes {
                return Ok(t.clone());
            }
            c.generation
        };
        let t = Arc::new(routes::Table::build(self.registry, &self.engine.repos()?));
        self.keep(g, "", |c| c.routes = Some(t.clone()));
        Ok(t)
    }

    // Lane w (P9f): who publishes a name, kept.
    /// The hosted repositories of format `format` that publish package
    /// `key` and protect their names, so its proxies fetch it not
    /// ([`pkgpod_engine::Engine::published_here`]): read once, and again
    /// after a repository, version or label changed, or a name was
    /// claimed or released ([`App::names_changed`]). Blocks.
    pub fn published_here(&self, format: &str, key: &str) -> Result<Arc<Vec<String>>> {
        use std::sync::atomic::Ordering;
        let k = (format.to_string(), key.to_string());
        // The number first: rows read after it are as new as it says,
        // or newer (then the next request reads them again).
        let n = self.names_gen.load(Ordering::Acquire);
        let g = {
            let c = self.cache();
            if let Some(p) = c.published.get(&k)
                && p.at == n
            {
                return Ok(p.by.clone());
            }
            c.generation
        };
        let by = Arc::new(self.engine.published_here(format, key)?);
        self.keep(g, key, |c| {
            if c.published.len() >= PUBLISHED_KEPT {
                c.published.clear();
            }
            c.published.insert(
                k,
                Publishers {
                    at: n,
                    by: by.clone(),
                },
            );
        });
        Ok(by)
    }

    /// A package name was claimed or released, or names taken in: who
    /// publishes one is read again ([`App::published_here`]). After the
    /// change is written.
    pub fn names_changed(&self) {
        self.names_gen
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    /// Makes a repository (the API's create). Nothing kept by its name
    /// outside the engine is an earlier repository's of that name: what
    /// a delete of one left (a drop of it failed) is dropped first, or
    /// the repository is not made. Repositories are made and deleted one
    /// at a time, so no delete of the name comes between the two.
    /// The addresses it fetches from are not trusted, as the engine
    /// makes them; the API's create trusts a server admin's.
    pub fn create_repo(&self, n: pkgpod_engine::NewRepo, actor: &str) -> Result<RepoInfo> {
        self.create_repo_checked(actor, pkgpod_engine::Trust::Other, |_| Ok(n))
    }

    /// Makes the repository `make` checks and says ([`App::create_repo`]),
    /// `make` run with no repository made or deleted meanwhile: what it
    /// finds of others by their names (a group's members) holds for the
    /// repository made. The addresses it fetches from are trusted as
    /// `trust` says.
    pub fn create_repo_checked(
        &self,
        actor: &str,
        trust: pkgpod_engine::Trust,
        make: impl FnOnce(&App) -> Result<pkgpod_engine::NewRepo>,
    ) -> Result<RepoInfo> {
        let _one = self.names();
        let mut n = make(self)?;
        // Lane d (P10b): a hosted repository given no quota gets the
        // server's quota_default_mib.
        let mib = ops::settings::QUOTA_DEFAULT_MIB.count(&self.db);
        if n.kind == Kind::Hosted && mib > 0 {
            if n.settings.is_null() {
                n.settings = serde_json::json!({});
            }
            if let Some(m) = n.settings.as_object_mut() {
                m.entry("quota_mib").or_insert(serde_json::json!(mib));
            }
        }
        // Before anything is dropped by it: `*` names every repository
        // in grants.
        pkgpod_engine::check_name("repository", &n.name)?;
        match self.engine.repo(&n.name) {
            // Taken: what is kept is that one's, and the engine refuses.
            Ok(_) => {}
            Err(pkgpod_engine::Error::NotFound(_)) => self.forget_name(&n.name, actor)?,
            Err(e) => return Err(e.into()),
        }
        let r = self.engine.create_repo_as(n, actor, trust)?;
        self.auth.audit_repo(
            actor,
            "repo create",
            r.id,
            &r.name,
            &format!("{} {}", r.format, r.kind.as_str()),
        );
        Ok(r)
    }

    /// One repository made or deleted at a time, and none while names
    /// are held ([`App::hold_names`]).
    fn names(&self) -> RwLockWriteGuard<'_, ()> {
        self.names.write().unwrap_or_else(|e| e.into_inner())
    }

    /// Holds repositories' names as they are: no repository is made or
    /// deleted until the guard is dropped. A request that checks a
    /// caller's rights on a repository by its name, then writes by that
    /// name (a grant, a label, settings), takes it before the check and
    /// keeps it through the write, so the write is to the repository the
    /// rights were checked on, not to one made again under its name
    /// meanwhile, whose admins are others. Kept only through work that
    /// waits for no other request, and never taken again while held: a
    /// create or delete waiting for the names keeps others from them.
    /// (A change of settings waits for one of the same repository's
    /// under way, which waits for none: [`App::hold_settings`].)
    pub fn hold_names(&self) -> Names<'_> {
        Names {
            _held: self.names.read().unwrap_or_else(|e| e.into_inner()),
        }
    }

    /// Holds repository `repo`'s settings for one change: another change
    /// of them waits until the guard is dropped. A change computes what
    /// it writes from what is stored (the settings it merges into, a
    /// group's members as a leaver is shown them, which members are new
    /// and so checked), so it takes this before it reads them and keeps
    /// it through its write, a republish and the write's undoing: no
    /// change made meanwhile is written over, nor a member taken out
    /// meanwhile put back unchecked. Taken with the names held
    /// ([`App::hold_names`]), never the other way round; a create or
    /// delete, which holds the names alone, writes settings (a group a
    /// deleted repository leaves) with none of these under way.
    pub fn hold_settings(&self, repo: &str) -> SettingsHeld<'_> {
        let (held, freed) = &self.changing;
        let mut held = held.lock().unwrap_or_else(|e| e.into_inner());
        while held.contains(repo) {
            #[cfg(test)]
            {
                let f = self
                    .settings_waits
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(f) = f {
                    f(repo)
                }
            }
            held = freed.wait(held).unwrap_or_else(|e| e.into_inner());
        }
        held.insert(repo.to_string());
        SettingsHeld {
            app: self,
            repo: repo.to_string(),
        }
    }

    /// Tests: what runs once a change of `repo`'s settings has read what
    /// it changes, before it writes ([`App::hold_settings`]); `repo` ""
    /// for the server's settings ([`api::settings_edit`]).
    #[cfg(test)]
    pub(crate) fn before_settings_write(&self, repo: &str) {
        let f = self
            .settings_read
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(f) = f {
            f(repo)
        }
    }

    /// Tests: what runs after a check of a caller's rights.
    #[cfg(test)]
    pub(crate) fn after_check(&self, repo: &str) {
        let f = self
            .checked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(f) = f {
            f(repo)
        }
    }

    /// Tests: what runs once a request's change of `repo` is made, before
    /// its row is written.
    #[cfg(test)]
    pub(crate) fn after_change(&self, repo: &str) {
        let f = self
            .changed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(f) = f {
            f(repo)
        }
    }

    /// Deletes repository `repo` (the API's delete) and drops what is
    /// kept by its name; `remove_tree`: a mirror's received tree too.
    /// Refused while a job of it runs. Its "repo delete" audit row says
    /// what became of that tree, written before another repository of
    /// the name is made, once the repository is gone, whatever fails
    /// after. A drop that fails is logged: the next making of the name
    /// does it. A tree removed is set aside at once and removed once
    /// repositories may be made and deleted again: none waits for a
    /// removal of terabytes. Each group that listed it keeps the names
    /// it held ([`App::delete_repo_leaving`]).
    pub fn delete_repo(&self, repo: &str, actor: &str, remove_tree: bool) -> Result<()> {
        self.delete_repo_leaving(repo, actor, remove_tree, Leave::Keep)
    }

    /// [`App::delete_repo`], each group that listed `repo` keeping what
    /// `leave` says of it: the names it held, or none (`--release`).
    /// The engine takes it out of its groups as it deletes it; each
    /// group's "repo settings" audit row says so.
    pub fn delete_repo_leaving(
        &self,
        repo: &str,
        actor: &str,
        remove_tree: bool,
        leave: Leave,
    ) -> Result<()> {
        self.delete_repo_then(repo, actor, remove_tree, leave, remove_set_aside)
    }

    /// [`App::delete_repo_leaving`], whose `remove` removes the trees
    /// set aside in a storage's trees directory.
    fn delete_repo_then(
        &self,
        repo: &str,
        actor: &str,
        remove_tree: bool,
        leave: Leave,
        remove: impl FnOnce(&Path),
    ) -> Result<()> {
        let trees = {
            let _one = self.names();
            // With the names: a sync or an import is started with them
            // held, and none starts after this.
            if let Some(id) = self.jobs.running(repo) {
                return Err(Error::Conflict(format!(
                    "{repo} is syncing (job {id}); stop it first"
                )));
            }
            let r = self.engine.repo(repo)?;
            // Its jobs go with it; their logs after it.
            let jobs = jobs::ids_of(self, r.id).unwrap_or_default();
            let left = self.engine.delete_repo_leaving(repo, leave)?;
            for g in &left {
                self.auth.audit_repo(
                    actor,
                    "repo settings",
                    g.id,
                    &g.name,
                    &member_deleted(repo, leave),
                );
            }
            // Its fetches stop, and nothing of them is left for one made
            // again under its id.
            self.fetch.forget_repo(r.id);
            crate::jobs::import::remove_staging(&r);
            drop_state(&r);
            crate::serving::mirrors::forget_lag(self, r.id);
            jobs::remove_logs(self, repo, &jobs);
            if let Err(e) = self.forget_name(repo, actor) {
                tracing::warn!("{repo} deleted, but not all kept by its name was dropped: {e}");
            }
            // A mirror's received tree (perhaps an adopted multi-TB one)
            // stays unless asked for.
            let tree = r.tree_dir();
            let (detail, aside) = match (r.kind, remove_tree) {
                (Kind::Mirror, false) => (format!("kept {}", tree.display()), Ok(false)),
                (Kind::Mirror, true) => {
                    // Beside the trees, on their filesystem: no mirror
                    // made again under the name finds it, and as no
                    // repository's name starts with a '.', none serves it.
                    // Under a name of its own: what a delete of another
                    // of this id left (a backup restored gives the ids
                    // made since it again) may still be there.
                    let aside = tree.with_file_name(format!(
                        ".{}.deleted-{}-{}",
                        r.name,
                        r.id,
                        pkgpod_base::random_hex(4)
                    ));
                    match std::fs::rename(&tree, &aside) {
                        Ok(()) => (format!("removed {}", tree.display()), Ok(true)),
                        Err(e) => (
                            format!("not removed {}: {e}", tree.display()),
                            Err(Error::Invalid(format!(
                                "deleted, but removing {}: {e}",
                                tree.display()
                            ))),
                        ),
                    }
                }
                _ => (String::new(), Ok(false)),
            };
            // By its id: the name is no repository's now.
            self.auth
                .audit_repo(actor, "repo delete", r.id, repo, &detail);
            let told = serde_json::json!({"actor": actor});
            webhooks::emit_or_log(self, "delete", repo, told);
            aside?.then(|| r.storage_path.join("trees"))
        };
        if let Some(trees) = trees {
            remove(&trees);
        }
        Ok(())
    }

    /// Drops what is kept by repository name `repo` outside the engine:
    /// its place in publisher trust rules and in groups (a delete takes
    /// it out of its groups itself; a group taken in from a dump may
    /// list a name no repository has), its downloads, badge token and
    /// repository tokens. Each is tried, a failure logged; the first is
    /// returned. (What is kept by its id, its grants, jobs and the
    /// formats' state, goes with its row.)
    fn forget_name(&self, repo: &str, actor: &str) -> Result<()> {
        let dropped = [
            ("place in trust rules", oidc::forget_repo(self, repo)),
            ("downloads", self.stats.forget(self, repo)),
            ("badge token", crate::serving::badge::drop_token(self, repo)),
            ("place in groups", self.leave_groups(repo, actor)),
            ("tokens", self.auth.forget_repo_tokens(repo)),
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
        for g in self.engine.leave_groups(repo, Leave::Keep)? {
            let detail = member_deleted(repo, Leave::Keep);
            self.auth
                .audit_repo(actor, "repo settings", g.id, &g.name, &detail);
        }
        Ok(())
    }

    pub fn served(&self, repo: &str) -> Result<Served> {
        let g = {
            let c = self.cache();
            if let Some(s) = c.repos.get(repo) {
                return Ok(s.clone());
            }
            c.generation
        };
        let r = self.engine.repo(repo)?;
        let s = Served {
            current: self.engine.current(&r)?,
            repo: r,
        };
        self.keep(g, repo, |c| {
            c.repos.insert(repo.to_string(), s.clone());
        });
        Ok(s)
    }

    pub fn labelled(&self, repo: &str, label: &str) -> Result<Version> {
        let k = (repo.to_string(), label.to_string());
        let g = {
            let c = self.cache();
            if let Some(v) = c.labels.get(&k) {
                return Ok(v.clone());
            }
            c.generation
        };
        let v = self.engine.resolve(repo, label)?;
        self.keep(g, repo, |c| {
            c.labels.insert(k, v.clone());
        });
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

/// Removes what mirror `r` kept in its storage's state directory
/// (`state/<name>/`: its syncs' caches, its console listing), as it is
/// deleted. Caches, which a mirror made again under the name builds
/// again; one not removed is logged, and fails nothing.
fn drop_state(r: &RepoInfo) {
    let dir = r.storage_path.join("state").join(&r.name);
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => tracing::info!("removed {}, kept by {}", dir.display(), r.name),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!("{}: removing {}: {e}", r.name, dir.display()),
    }
}

/// Removes from `trees`, a storage's trees directory, what deletes set
/// aside of the trees they removed ([`App::delete_repo`]): the last
/// one's, and what an earlier one left (the server stopped during the
/// removal, or it failed). A failure is logged; the next delete or start
/// tries again. One removal at a time.
fn remove_set_aside(trees: &Path) {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(rd) = std::fs::read_dir(trees) else {
        return;
    };
    for e in rd.flatten() {
        if !e.file_name().to_str().is_some_and(set_aside) {
            continue;
        }
        let p = e.path();
        match std::fs::remove_dir_all(&p) {
            Ok(()) => tracing::info!("removed {}, a deleted mirror's tree", p.display()),
            Err(e) => tracing::warn!("removing {}, a deleted mirror's tree: {e}", p.display()),
        }
    }
}

/// Whether `name`, in a storage's trees directory, is a deleted
/// mirror's tree set aside: `.<name>.deleted-<id>-<hex>` (or, set aside
/// before, `.<name>.deleted-<id>`).
fn set_aside(name: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
    name.strip_prefix('.')
        .and_then(|n| n.rsplit_once(".deleted-"))
        .is_some_and(|(n, rest)| {
            !n.is_empty()
                && match rest.split_once('-') {
                    Some((id, h)) => digits(id) && hex(h),
                    None => digits(rest),
                }
        })
}

/// What a [`member_deleted`] detail says after the member when the
/// group kept none of the names it held.
const RELEASED: &str = "; its names released";

/// The detail of a group's "repo settings" audit row that says member
/// `repo` was taken out as it was deleted, leaving the group what
/// `leave` says.
fn member_deleted(repo: &str, leave: Leave) -> String {
    match leave {
        Leave::Keep => format!("member {repo} deleted"),
        Leave::Release => format!("member {repo} deleted{RELEASED}"),
    }
}

/// The member a [`member_deleted`] detail names.
pub(crate) fn deleted_member(detail: &str) -> Option<&str> {
    let d = detail.strip_suffix(RELEASED).unwrap_or(detail);
    d.strip_prefix("member ")?.strip_suffix(" deleted")
}

/// Runs the server until SIGINT or SIGTERM: the management listener, the
/// serving listeners in the database, and the background jobs.
pub async fn run(app: Arc<App>) -> Result<(), String> {
    // One server per data directory: a second would take the first's
    // running jobs for ones a stop left. Held until this returns.
    let lock = lock_data_dir(&app.cfg.data_dir)?;
    // A storage whose directory does not hold its mark is offline: its
    // repositories answer 503, and nothing below touches its directory.
    for s in app.engine.check_storages().map_err(|e| e.to_string())? {
        let why = s.offline.as_deref().unwrap_or("");
        tracing::error!(
            "storage {} ({}) is offline: {why}; its repositories answer 503 until it is back: {}",
            s.name,
            s.path.display(),
            pkgpod_engine::Engine::storage_remedy(&s.name, why)
        );
    }
    // How full the disks are, before anything is served; then every 30s.
    app.disk.sample(&app);
    // Only the running server owns jobs: admin commands open the same
    // database while a server runs.
    jobs::recover(&app.db).map_err(|e| e.to_string())?;
    jobs::remove_leftovers(&app);
    // The syncs the server stopped under, run again.
    jobs::requeue(&app);
    // Trees deleted mirrors' deletes set aside and did not remove, aside
    // from the start: they may be large.
    let a = app.clone();
    let _ = std::thread::Builder::new()
        .name("remove-trees".into())
        .spawn(move || {
            for (name, path) in a.engine.storages().unwrap_or_default() {
                if a.engine.offline(&name).is_none() {
                    remove_set_aside(&path.join("trees"));
                }
            }
        });
    listeners::reconcile(&app);
    let sched = jobs::scheduler(app.clone());
    let republish = jobs::republish::worker(app.clone());
    let counts = stats::writer(app.clone());
    let failed = auth::failed_writer(app.clone());
    let hooks = webhooks::worker(app.clone());
    let held = ops::held_expiry::spawn(app.clone());
    let lag = serving::mirrors::watch(app.clone());
    let disks = ops::disk::watch(app.clone());
    let caches = ops::cache::watch(app.clone());
    let daily = ops::daily::spawn(app.clone());
    let quotas = ops::quota::spawn(app.clone());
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
            app.fetch.shutdown().await;
            drop(lock);
            return r.unwrap_or_else(|e| Err(e.to_string()));
        }
        _ = shutdown_signal() => {}
    }
    // Not ready from now on: readyz says so while the requests in flight
    // are answered.
    app.stopping
        .store(true, std::sync::atomic::Ordering::Relaxed);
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
    republish.abort();
    daily.abort();
    quotas.abort();
    hooks.abort();
    held.abort();
    lag.abort();
    disks.abort();
    caches.abort();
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
    // Then the fetches, after the drain: a proxy's download it answered
    // followed its fetch to the end. Those left are aborted, nothing of
    // theirs kept half done.
    app.fetch.shutdown().await;
    // The downloads counted last.
    counts.abort();
    let app2 = app.clone();
    if let Ok(Err(e)) = tokio::task::spawn_blocking(move || app2.stats.flush(&app2)).await {
        tracing::warn!("download counts: {e}");
    }
    // And the failed logins (a burst cut by the stop among them).
    failed.abort();
    let app2 = app.clone();
    let _ = tokio::task::spawn_blocking(move || app2.auth.end_failed()).await;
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

    use axum::Json;
    use axum::extract::{Path, Query, State};
    use pkgpod_engine::NewRepo;
    use pkgpod_proto::host::Host;
    use serde_json::json;

    use super::*;
    use crate::api::{self, Who};

    #[tokio::test(flavor = "multi_thread")]
    async fn a_job_that_does_not_stop_in_time_is_recorded_stopped() {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        let r = app
            .create_repo(new("m", Kind::Mirror, json!({})), "test")
            .unwrap();
        // Work that does not look at its cancel flag.
        let go_on = Arc::new(AtomicBool::new(false));
        let go = go_on.clone();
        let id = jobs::start(
            &app,
            &app.hold_names(),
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
            ("stopped", "the server stopped", true)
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

    /// `hello`, and all that is kept of it outside the engine: by its id
    /// dev's grant, a format's state and a job; by its name the group
    /// `all` listing it, a publisher trust rule, a badge token and
    /// downloads.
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
        app.kv(&r).put("hello", b"", None).unwrap();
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
                       VALUES ((SELECT id FROM repos WHERE name = 'hello'), 'import', 'ok', 'test', 0);",
                )
            })
            .unwrap();
        assert_eq!(kept(app), [1; 7]);
        r
    }

    /// What is kept of `hello`: the grants on a repository, the trust
    /// rules naming it, its badge token, downloads, the formats' state,
    /// the groups listing it, the jobs (only hello has grants, state and
    /// jobs).
    fn kept(app: &App) -> [i64; 7] {
        let [a, b, c, d, e, f] = app
            .db
            .read(|c| {
                c.query_row(
                    "SELECT (SELECT count(*) FROM grants WHERE repo IS NOT NULL),
                       (SELECT count(*) FROM trust_rules WHERE repos LIKE '%\"hello\"%'),
                       (SELECT count(*) FROM badge_tokens WHERE repo = 'hello'),
                       (SELECT count(*) FROM downloads WHERE repo = 'hello'),
                       (SELECT count(*) FROM format_state),
                       (SELECT count(*) FROM jobs)",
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

    /// What a client is told of the server's own failures names no path
    /// of the server: an I/O error's (a 500, or a 507 when a disk is
    /// full), the database's, the engine's. The client's errors, and a
    /// store's, keep their words.
    #[tokio::test]
    async fn error_bodies_name_no_path() {
        use pkgpod_engine::Error as E;
        use std::io::ErrorKind;
        let at = |kind: ErrorKind| {
            pkgpod_base::Error::io(
                std::path::Path::new("/srv/pkgpod/storages/main/store/tmp"),
                kind.into(),
            )
        };
        let full = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),
            None,
        );
        let room = "the server has no room for the upload";
        for (e, want) in [
            (
                Error::Base(at(ErrorKind::PermissionDenied)),
                (500, "internal error"),
            ),
            (
                Error::Base(at(ErrorKind::StorageFull)),
                (507, "insufficient storage"),
            ),
            (
                Error::Engine(E::Base(at(ErrorKind::NotADirectory))),
                (500, "internal error"),
            ),
            (
                Error::Engine(E::Base(at(ErrorKind::QuotaExceeded))),
                (507, "insufficient storage"),
            ),
            (
                Error::Engine(E::Db(rusqlite::Error::InvalidQuery)),
                (500, "internal error"),
            ),
            (
                Error::Engine(E::Corrupt("label without version".into())),
                (500, "internal error"),
            ),
            (Error::Db(full), (507, "insufficient storage")),
            (
                Error::Store(pkgpod_proto::StoreError::store(Some(
                    ErrorKind::StorageFull,
                ))),
                (507, room),
            ),
            (
                Error::Engine(E::Invalid("hello 1.0.0 is not a gem".into())),
                (400, "hello 1.0.0 is not a gem"),
            ),
            (
                Error::Engine(E::Conflict("hello 1.0.0 is there".into())),
                (409, "hello 1.0.0 is there"),
            ),
            (
                Error::NotFound("no repository hello".into()),
                (404, "no repository hello"),
            ),
        ] {
            let said = format!("{e}");
            let r = e.into_response();
            let st = r.status().as_u16();
            let body = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!((st, &body["error"]), (want.0, &json!(want.1)), "{said}");
            assert!(!body.to_string().contains("/srv"), "{body}");
        }
    }

    /// Every error is answered in the envelope: its words, a code and a
    /// class by its status, an id of its own, the field at fault where
    /// there is one, kept by no cache without asking.
    #[tokio::test]
    async fn errors_are_answered_in_the_envelope() {
        use pkgpod_engine::Error as E;
        let mut ids = HashSet::new();
        for (e, want) in [
            (
                Error::Invalid("hello is not a name".into()),
                json!({"error": "hello is not a name", "code": "invalid", "class": "validation"}),
            ),
            (
                Error::field("jobs_days", "jobs_days: 0 (keep all) to 3650"),
                json!({"error": "jobs_days: 0 (keep all) to 3650", "code": "invalid",
                       "class": "validation", "field": "jobs_days"}),
            ),
            (
                Error::Unauthorized,
                json!({"error": "authentication required", "code": "unauthorized", "class": "auth"}),
            ),
            (
                Error::Forbidden("server admins only".into()),
                json!({"error": "server admins only", "code": "forbidden", "class": "auth"}),
            ),
            (
                Error::Engine(E::NotFound("no repository acme".into())),
                json!({"error": "no repository acme", "code": "not_found", "class": "permanent"}),
            ),
            (
                Error::Conflict("acme changed".into()),
                json!({"error": "acme changed", "code": "conflict", "class": "permanent"}),
            ),
            (
                Error::Engine(E::Corrupt("label without version".into())),
                json!({"error": "internal error", "code": "internal", "class": "transient"}),
            ),
        ] {
            let r = e.into_response();
            assert_eq!(r.headers()[axum::http::header::CACHE_CONTROL], "no-cache");
            let body = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
            let mut body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let id = body
                .as_object_mut()
                .unwrap()
                .remove("id")
                .unwrap()
                .as_str()
                .unwrap()
                .to_string();
            assert!(
                id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit()),
                "{id}"
            );
            assert!(ids.insert(id));
            assert_eq!(body, want);
        }
    }

    /// A blocking task that panicked is the server's failure: a 500 in
    /// fixed words, never a 400 in the panic's (which may name a path).
    #[tokio::test]
    async fn errors_a_panicked_task_is_a_500_in_fixed_words() {
        let e = tokio::task::spawn_blocking(|| {
            panic!("reading /srv/pkgpod/storages/main/store/tmp/x");
        })
        .await
        .unwrap_err();
        let r = Error::from(e).into_response();
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"], "internal error");
        assert!(!body.to_string().contains("/srv"), "{body}");
    }

    /// What the cache keeps was read with no change made meanwhile. A
    /// change written while a request reads (a public proxy or group
    /// made private, a label taken off, a repository made) is never kept
    /// for the generation after it: the next request reads afresh, not
    /// what the first one read before the change. Neither a proxy's nor
    /// a group's change of settings republishes, so no later bump would
    /// empty the cache of what was kept.
    #[test]
    fn served_cache_race() {
        let (_d, app) = crate::serving::proxy::tests::app();
        crate::serving::proxy::tests::proxy_repo(&app, "pp", "pypi", "http://127.0.0.1:9/");
        for (name, kind, settings) in [
            ("hello", Kind::Hosted, json!({})),
            (
                "all",
                Kind::Group,
                json!({"members": ["hello"], "visibility": "public"}),
            ),
        ] {
            app.create_repo(new(name, kind, settings), "test").unwrap();
        }
        app.engine
            .label("hello", "rel", Some(1), "", false, "test")
            .unwrap();
        // `change` made once, as soon as a read of `what` (a repository's
        // name, "" for the routes) has read what it would keep.
        let race = |what: &'static str, change: Box<dyn FnOnce(&App) + Send>| {
            let change = Mutex::new(Some(change));
            let a = app.clone();
            *app.cache_read.lock().unwrap() = Some(Arc::new(move |w: &str| {
                if w == what
                    && let Some(f) = change.lock().unwrap().take()
                {
                    f(&a)
                }
            }));
        };
        let private = |name: &'static str| -> Box<dyn FnOnce(&App) + Send> {
            Box::new(move |a: &App| {
                a.engine
                    .update_settings(name, &json!({"visibility": "private"}))
                    .unwrap();
            })
        };
        let seen = |name: &str| {
            let s = app.served(name).unwrap();
            s.repo.setting_str("visibility").to_string()
        };
        for name in ["pp", "all"] {
            race(name, private(name));
            assert_eq!(seen(name), "public", "{name}: read before the change");
            assert_eq!(seen(name), "private", "{name}: kept from before the change");
        }
        race(
            "hello",
            Box::new(|a: &App| a.engine.unlabel("hello", "rel").unwrap()),
        );
        assert_eq!(app.labelled("hello", "rel").unwrap().seq, 1);
        assert!(
            app.labelled("hello", "rel").is_err(),
            "a label taken off is still found"
        );
        race(
            "",
            Box::new(|a: &App| {
                a.engine
                    .create_repo(new("late", Kind::Hosted, json!({})), "test")
                    .unwrap();
            }),
        );
        assert!(!app.routes().unwrap().unrouted.contains("late"));
        assert!(
            app.routes().unwrap().unrouted.contains("late"),
            "a repository made is not routed"
        );
        *app.cache_read.lock().unwrap() = None;
    }

    /// A storage moved (its files and mark taken to another directory,
    /// `storage set` there) is served from there at once: what the
    /// cache kept of its repositories, the old path, goes.
    #[test]
    fn served_sees_a_storage_moved_at_once() {
        let (d, app) = crate::serving::proxy::tests::app();
        let hdd = d.path().join("hdd");
        app.engine.set_storage("hdd", &hdd, false).unwrap();
        let mut n = new("hello", Kind::Hosted, json!({}));
        n.storage = Some("hdd".into());
        app.create_repo(n, "test").unwrap();
        assert_eq!(app.served("hello").unwrap().repo.storage_path, hdd);
        let moved = d.path().join("moved");
        std::fs::rename(&hdd, &moved).unwrap();
        app.engine.set_storage("hdd", &moved, false).unwrap();
        assert_eq!(app.served("hello").unwrap().repo.storage_path, moved);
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
        assert!(!app.kv(&made).has("hello"));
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

    /// A delete tries every drop of what is kept by the name, though
    /// one fails (here its badge token's): the repository is deleted,
    /// with what is kept by its id, and what it left is dropped before
    /// one of its name is made, which is refused while that cannot be
    /// done.
    #[test]
    fn what_a_deleted_repository_left_failing_to_drop_is_not_a_new_ones() {
        let (_d, app) = crate::serving::proxy::tests::app();
        hello_and_its_own(&app);
        let keep_badge = |on: bool| {
            app.db
                .write(|tx| {
                    tx.execute_batch(if on {
                        "CREATE TRIGGER keep_badge BEFORE DELETE ON badge_tokens
                         BEGIN SELECT RAISE(ABORT, 'badge token kept'); END;"
                    } else {
                        "DROP TRIGGER keep_badge"
                    })
                })
                .unwrap()
        };
        keep_badge(true);
        let deleted = app.delete_repo("hello", "test", false);
        assert!(app.engine.repo("hello").is_err(), "hello is deleted");
        assert!(
            app.create_repo(new("hello", Kind::Hosted, json!({})), "test")
                .is_err(),
            "hello made again with the deleted one's badge token"
        );
        assert!(app.engine.repo("hello").is_err());
        assert_eq!(kept(&app), [0, 0, 1, 0, 0, 0, 0], "the rest dropped");
        keep_badge(false);
        let made = app
            .create_repo(new("hello", Kind::Hosted, json!({})), "test")
            .unwrap();
        assert_eq!(kept(&app), [0; 7], "the deleted hello's");
        assert!(!app.kv(&made).has("hello"));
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

    /// A repository's tokens go with its name: deleted with it; one a
    /// deleted repository left is dropped as its name is made again,
    /// which it does not read.
    #[test]
    fn a_repositorys_tokens_go_with_its_name() {
        let (_d, app) = crate::serving::proxy::tests::app();
        app.create_repo(new("hello", Kind::Hosted, json!({})), "test")
            .unwrap();
        app.auth.create_repo_token("hello", "ci", None).unwrap();
        app.auth.create_repo_token("acme", "ci", None).unwrap();
        app.delete_repo("hello", "test", false).unwrap();
        assert!(app.auth.repo_tokens("hello").unwrap().is_empty());
        assert_eq!(app.auth.repo_tokens("acme").unwrap().len(), 1);
        let (left, _) = app.auth.create_repo_token("hello", "old", None).unwrap();
        app.create_repo(new("hello", Kind::Hosted, json!({})), "test")
            .unwrap();
        assert!(app.auth.token(&left).is_none());
        assert_eq!(app.auth.repo_tokens("acme").unwrap().len(), 1);
    }

    /// `hello`, and dev, who has `role` on it, as a caller.
    fn dev_on_hello(app: &App, role: auth::Role) -> auth::Caller {
        app.create_repo(new("hello", Kind::Hosted, json!({})), "test")
            .unwrap();
        let dev = app.auth.create_user("dev", "dev-password", false).unwrap();
        app.auth.grant("hello", "user:dev", role).unwrap();
        auth::Caller {
            user: Some(dev),
            scope: None,
        }
    }

    /// Deletes hello and makes it again, on a thread; the receiver hears
    /// when it is made.
    fn made_again(app: &Arc<App>) -> (std::thread::JoinHandle<()>, mpsc::Receiver<()>) {
        let (tx, rx) = mpsc::channel();
        let a = app.clone();
        let t = std::thread::spawn(move || {
            a.delete_repo("hello", "test", false).unwrap();
            a.create_repo(new("hello", Kind::Hosted, json!({})), "test")
                .unwrap();
            tx.send(()).unwrap();
        });
        (t, rx)
    }

    /// A write by name after a check of the caller's right on that name,
    /// both under the names held: hello is deleted and made again only
    /// after, so the write is the deleted hello's (dropped with it), and
    /// the new hello has none of it.
    #[test]
    fn a_deleted_repositorys_admin_checked_under_the_names_writes_not_to_a_new_one() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let dev = dev_on_hello(&app, auth::Role::Admin);
        let held = app.hold_names();
        app.repo_for(&dev, "hello", auth::Role::Admin).unwrap();
        let (t, made) = made_again(&app);
        let between = made.recv_timeout(Duration::from_millis(300)).is_ok();
        app.auth
            .grant("hello", "user:dev", auth::Role::Admin)
            .unwrap();
        drop(held);
        t.join().unwrap();
        assert_eq!(
            app.auth.grants(Some("hello")).unwrap().len(),
            0,
            "the deleted hello's admin granted itself the new hello"
        );
        assert!(
            !between,
            "hello deleted and made again under the names held"
        );
    }

    /// Runs `write`, a handler of the API on hello, deleting hello and
    /// making it again between the handler's check of the caller's right
    /// and what it does then; whether that delete was done meanwhile.
    async fn across_a_delete<T: Send + 'static>(
        app: &Arc<App>,
        write: impl std::future::Future<Output = Result<T>> + Send + 'static,
    ) -> bool {
        let (checked_tx, checked) = mpsc::channel();
        let (go, go_rx) = mpsc::channel::<()>();
        let go_rx = Mutex::new(Some(go_rx));
        *app.checked.lock().unwrap() = Some(Arc::new(move |repo: &str| {
            let first = go_rx.lock().unwrap().take();
            if let (true, Some(go)) = (repo == "hello", first) {
                checked_tx.send(()).unwrap();
                go.recv_timeout(Duration::from_secs(30)).unwrap();
            }
        }));
        let w = tokio::spawn(write);
        checked
            .recv_timeout(Duration::from_secs(30))
            .expect("hello's right checked");
        let (t, made) = made_again(app);
        let between = made.recv_timeout(Duration::from_millis(300)).is_ok();
        go.send(()).unwrap();
        // Done on the deleted hello, or refused: either way not on the new.
        let _ = w.await.unwrap();
        t.join().unwrap();
        *app.checked.lock().unwrap() = None;
        between
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_deleted_repositorys_admin_grants_nothing_on_a_new_one() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let dev = dev_on_hello(&app, auth::Role::Admin);
        let req = api::GrantReq {
            subject: "user:dev".into(),
            role: "admin".into(),
            destroy: None,
        };
        let write = api::grant(
            State(app.clone()),
            Who(dev),
            Path("hello".into()),
            Json(req),
        );
        let between = across_a_delete(&app, write).await;
        assert_eq!(
            app.auth.grants(Some("hello")).unwrap().len(),
            0,
            "the deleted hello's admin granted itself the new hello"
        );
        assert!(!between, "hello deleted and made again during the grant");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_deleted_repositorys_admin_changes_no_settings_of_a_new_one() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let dev = dev_on_hello(&app, auth::Role::Admin);
        let req = api::PatchReq {
            settings: json!({"visibility": "public"}),
            release: false,
            ..Default::default()
        };
        let write = api::repo_patch(
            State(app.clone()),
            Who(dev),
            Path("hello".into()),
            Query(Default::default()),
            Json(req),
        );
        let between = across_a_delete(&app, write).await;
        assert!(
            pkgpod_proto::Visibility::of(&app.engine.repo("hello").unwrap())
                != pkgpod_proto::Visibility::Public,
            "the deleted hello's admin made the new hello public"
        );
        assert!(!between, "hello deleted and made again during the change");
    }

    /// hello and acme, files repositories only those granted may read,
    /// and group g listing hello; dev, hello's admin (and g's with
    /// `dev_on_g`), and gadm, g's and acme's.
    fn group_of_hello(app: &App, dev_on_g: bool) -> (auth::Caller, auth::Caller) {
        for r in ["hello", "acme"] {
            app.create_repo(new(r, Kind::Hosted, json!({})), "test")
                .unwrap();
        }
        app.create_repo(new("g", Kind::Group, json!({"members": ["hello"]})), "test")
            .unwrap();
        let caller = |name: &str, admin_on: &[&str]| {
            let u = app
                .auth
                .create_user(name, &format!("{name}-password"), false)
                .unwrap();
            for r in admin_on {
                app.auth
                    .grant(r, &format!("user:{name}"), auth::Role::Admin)
                    .unwrap();
            }
            auth::Caller {
                user: Some(u),
                scope: None,
            }
        };
        let dev = caller(
            "dev",
            if dev_on_g {
                &["hello", "g"]
            } else {
                &["hello"]
            },
        );
        (dev, caller("gadm", &["g", "acme"]))
    }

    /// The API's change of g's members to `list` by `who`.
    fn members_of_g(
        app: &Arc<App>,
        who: &auth::Caller,
        list: &[&str],
    ) -> impl std::future::Future<Output = Result<Json<serde_json::Value>>> + Send + 'static {
        api::repo_patch(
            State(app.clone()),
            Who(who.clone()),
            Path("g".into()),
            Query(Default::default()),
            Json(api::PatchReq {
                settings: json!({ "members": list }),
                release: false,
                ..Default::default()
            }),
        )
    }

    /// Runs `first`, a change of `repo`'s settings, and from its read of
    /// what it changes to its write starts `then`, another, which waits
    /// for it having read nothing. Their answers, in that order.
    pub(crate) async fn settings_race<F, T>(
        app: &Arc<App>,
        repo: &'static str,
        first: F,
        then: T,
    ) -> (Result<serde_json::Value>, Result<serde_json::Value>)
    where
        F: std::future::Future<Output = Result<Json<serde_json::Value>>> + Send + 'static,
        T: std::future::Future<Output = Result<Json<serde_json::Value>>> + Send + 'static,
    {
        let (waits_tx, waits) = mpsc::channel();
        let waits_tx = Mutex::new(waits_tx);
        *app.settings_waits.lock().unwrap() = Some(Arc::new(move |held: &str| {
            let _ = waits_tx.lock().unwrap().send(held.to_string());
        }));
        let then = Mutex::new(Some(then));
        let waits = Mutex::new(waits);
        let rt = tokio::runtime::Handle::current();
        let (started_tx, started) = mpsc::channel();
        let started_tx = Mutex::new(started_tx);
        *app.settings_read.lock().unwrap() = Some(Arc::new(move |read: &str| {
            let Some(then) = then.lock().unwrap().take() else {
                return;
            };
            assert_eq!(read, repo);
            started_tx.lock().unwrap().send(rt.spawn(then)).unwrap();
            let waited = waits
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(30))
                .expect("the other change waits");
            assert_eq!(waited, repo);
        }));
        let first = tokio::spawn(first).await.unwrap().map(|j| j.0);
        let then = started
            .recv_timeout(Duration::from_secs(30))
            .expect("the other change started between the read and the write")
            .await
            .unwrap()
            .map(|j| j.0);
        *app.settings_read.lock().unwrap() = None;
        *app.settings_waits.lock().unwrap() = None;
        (first, then)
    }

    /// hello's admin takes it out of g ("leave", having no right on g)
    /// while g's admin adds acme: the leave waits for the add and takes
    /// hello out of the list the add wrote, so acme stays in.
    #[tokio::test(flavor = "multi_thread")]
    async fn settings_race_a_leave_keeps_a_member_added_meanwhile() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let (dev, gadm) = group_of_hello(&app, false);
        let (added, left) = settings_race(
            &app,
            "g",
            members_of_g(&app, &gadm, &["hello", "acme"]),
            members_of_g(&app, &dev, &[]),
        )
        .await;
        assert_eq!(
            added.unwrap()["settings"]["members"],
            json!(["hello", "acme"])
        );
        assert_eq!(
            left.unwrap(),
            json!({"name": "g", "format": "files", "kind": "group"})
        );
        assert_eq!(
            app.engine.repo("g").unwrap().setting_list("members"),
            ["acme"]
        );
    }

    /// g's admin sends the members it was shown before hello was taken
    /// out (by its admin leaving, or as an admin of g too) and adds acme:
    /// the list waits for that change, and hello in it is then a member
    /// added, checked as one: g's admin may not read hello, so it is
    /// refused and hello is not put back.
    #[tokio::test(flavor = "multi_thread")]
    async fn settings_race_a_list_from_before_hello_left_is_checked_after() {
        for dev_on_g in [false, true] {
            let (_d, app) = crate::serving::proxy::tests::app();
            let (dev, gadm) = group_of_hello(&app, dev_on_g);
            let (left, added) = settings_race(
                &app,
                "g",
                members_of_g(&app, &dev, &[]),
                members_of_g(&app, &gadm, &["hello", "acme"]),
            )
            .await;
            left.unwrap();
            let e = added.unwrap_err();
            assert!(
                matches!(e, Error::NotFound(_)) && e.to_string() == "no repository hello",
                "{dev_on_g}: {e}"
            );
            let stored = app.engine.repo("g").unwrap().setting_list("members");
            assert!(stored.is_empty(), "{dev_on_g}: {stored:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_deleted_repositorys_writer_labels_nothing_of_a_new_one() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let dev = dev_on_hello(&app, auth::Role::Write);
        let req = api::LabelReq {
            name: "stable".into(),
            version: None,
            note: String::new(),
            force: false,
            rolling: false,
        };
        let write = api::label(
            State(app.clone()),
            Who(dev),
            Path("hello".into()),
            Json(req),
        );
        let between = across_a_delete(&app, write).await;
        assert!(
            app.engine.resolve("hello", "stable").is_err(),
            "the deleted hello's writer labelled the new hello's version"
        );
        assert!(!between, "hello deleted and made again during the label");
    }

    /// A mirror's tree removed with it is set aside while creates and
    /// deletes wait, and removed once they no longer do: a repository is
    /// made while it is removed.
    #[test]
    fn a_deleted_repositorys_tree_is_removed_with_the_names_free() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let m = app
            .create_repo(new("m", Kind::Mirror, json!({})), "test")
            .unwrap();
        let tree = m.tree_dir();
        std::fs::write(tree.join("hello.txt"), "hello").unwrap();
        let asides = |trees: &std::path::Path| -> Vec<std::path::PathBuf> {
            std::fs::read_dir(trees)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| {
                    let n = p.file_name().unwrap().to_string_lossy();
                    n.starts_with(&format!(".m.deleted-{}-", m.id))
                })
                .collect()
        };
        let mut ran = false;
        app.delete_repo_then("m", "test", true, Leave::Keep, |trees| {
            let (tx, rx) = mpsc::channel();
            let a = app.clone();
            std::thread::spawn(move || {
                let made = a.create_repo(new("other", Kind::Hosted, json!({})), "test");
                tx.send(made.is_ok()).unwrap()
            });
            assert_eq!(
                rx.recv_timeout(Duration::from_secs(5)),
                Ok(true),
                "a repository made while m's tree is removed"
            );
            assert!(!tree.exists(), "m's tree is no more where it was");
            let aside = asides(trees);
            assert!(
                aside.len() == 1 && aside[0].join("hello.txt").is_file(),
                "set aside: {aside:?}"
            );
            remove_set_aside(trees);
            assert_eq!(asides(trees), Vec::<std::path::PathBuf>::new());
            ran = true;
        })
        .unwrap();
        assert!(ran);
        assert!(!tree.exists(), "m's tree removed");
        let rows = app.auth.audit_log(10).unwrap();
        let deleted: Vec<_> = rows
            .iter()
            .filter(|r| r["action"] == "repo delete")
            .map(|r| (&r["target"], &r["detail"]))
            .collect();
        let said = json!(format!("removed {}", tree.display()));
        assert_eq!(deleted, [(&json!("m"), &said)]);
    }

    /// The "repo delete" rows in the audit log: (target, detail).
    fn deletes(app: &App) -> Vec<(String, String)> {
        let rows = app.auth.audit_log(50).unwrap();
        rows.iter()
            .filter(|r| r["action"] == "repo delete")
            .map(|r| {
                let s = |k: &str| r[k].as_str().unwrap_or("").to_string();
                (s("target"), s("detail"))
            })
            .collect()
    }

    /// A delete whose removal of a mirror's tree fails (here the tree is
    /// not there) answers the failure, and is still in the server's
    /// record: its "repo delete" row says what became of the tree.
    #[test]
    fn a_deleted_repositorys_tree_not_removed_is_audited() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let m = app
            .create_repo(new("m", Kind::Mirror, json!({})), "test")
            .unwrap();
        let tree = m.tree_dir();
        std::fs::remove_dir_all(&tree).unwrap();
        let e = app.delete_repo("m", "test", true);
        assert!(e.is_err(), "{e:?}");
        assert!(app.engine.repo("m").is_err(), "m is deleted");
        let rows = deletes(&app);
        assert_eq!(rows.len(), 1, "m's delete is not in the audit log");
        let said = format!("not removed {}: ", tree.display());
        assert!(rows[0].0 == "m" && rows[0].1.starts_with(&said), "{rows:?}");
    }

    /// A mirror's tree is set aside under a name no other has, though
    /// what a deleted mirror of the same id left there (the id given
    /// again after a restart) is still there: both are removed.
    #[test]
    fn a_deleted_repositorys_tree_is_set_aside_beside_one_left_of_its_id() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let m = app
            .create_repo(new("m", Kind::Mirror, json!({})), "test")
            .unwrap();
        let tree = m.tree_dir();
        std::fs::write(tree.join("hello.txt"), "hello").unwrap();
        let left = tree.with_file_name(format!(".m.deleted-{}", m.id));
        std::fs::create_dir_all(&left).unwrap();
        std::fs::write(left.join("hello.txt"), "acme").unwrap();
        let e = app.delete_repo("m", "test", true);
        assert!(e.is_ok(), "m's tree not set aside: {e:?}");
        assert!(!tree.exists() && !left.exists(), "both removed");
        let said = format!("removed {}", tree.display());
        assert_eq!(deletes(&app), [("m".to_string(), said)]);
    }

    /// A format's change in hello whose row is written once hello was
    /// deleted and made again: the row is not the new hello's.
    #[test]
    fn a_deleted_repositorys_write_is_not_in_a_new_ones_activity() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let old = app
            .create_repo(new("hello", Kind::Hosted, json!({})), "test")
            .unwrap();
        app.delete_repo("hello", "test", false).unwrap();
        let made = app
            .create_repo(new("hello", Kind::Hosted, json!({})), "test")
            .unwrap();
        Host::audit_in(&*app, "dev", "upload", &old, "hello-1.0.0.txt");
        Host::audit_in(&*app, "ann", "upload", &made, "hello-1.0.1.txt");
        let shown: Vec<_> = app
            .auth
            .audit_for(made.id, 50)
            .unwrap()
            .into_iter()
            .filter(|r| r["action"] == "upload")
            .map(|r| r["actor"].clone())
            .collect();
        assert_eq!(
            shown,
            [json!("ann")],
            "the deleted hello's upload is in the new hello's Activity"
        );
    }

    /// A format's row of a change in hello, not written as hello was
    /// deleted and made again before it, is in the server's log: who did
    /// what, in which repository, and the change.
    #[test]
    fn a_deleted_repositorys_write_without_its_row_is_logged() {
        use tracing_subscriber::layer::SubscriberExt;
        let (_d, app) = crate::serving::proxy::tests::app();
        let old = app
            .create_repo(new("hello", Kind::Hosted, json!({})), "test")
            .unwrap();
        app.delete_repo("hello", "test", false).unwrap();
        app.create_repo(new("hello", Kind::Hosted, json!({})), "test")
            .unwrap();
        let w = crate::serving::proxy::tests::Warned::default();
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(w.clone()));
        // Tracing keeps a callsite's interest from its first use: one first
        // used on another test's thread (other tests log this line too)
        // while this subscriber is the only one is kept as never logged.
        // Used once, then its interest made again here, it is logged.
        Host::audit_in(&*app, "dev", "upload", &old, "hello-1.0.0.txt");
        tracing::callsite::rebuild_interest_cache();
        w.0.lock().unwrap().clear();
        Host::audit_in(&*app, "dev", "upload", &old, "hello-1.0.0.txt");
        let said = format!(
            "not in the audit log: dev upload in hello (id {}): hello-1.0.0.txt (hello was deleted)",
            old.id
        );
        let warned = w.0.lock().unwrap().clone();
        let dropped: Vec<_> = warned
            .iter()
            .filter(|l| l.starts_with("not in the audit log:"))
            .collect();
        assert_eq!(dropped, [&said], "{warned:?}");
    }

    /// What a delete set aside and did not remove (the server stopped) is
    /// removed by the next removal; nothing else in the trees is.
    #[test]
    fn a_deleted_repositorys_tree_left_set_aside_is_removed_next_time() {
        let d = tempfile::tempdir().unwrap();
        let trees = d.path().join("trees");
        for dir in [
            ".m.deleted-3/a",
            ".m.deleted-3-0a1b2c3d/a",
            ".m.deleted-/a",
            ".m.deleted-3-/a",
            ".m.deleted-x-0a/a",
            "m/a",
            ".m.import/a",
        ] {
            std::fs::create_dir_all(trees.join(dir)).unwrap();
        }
        remove_set_aside(&trees);
        let mut left: Vec<String> = std::fs::read_dir(&trees)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(
            left,
            [
                ".m.deleted-",
                ".m.deleted-3-",
                ".m.deleted-x-0a",
                ".m.import",
                "m"
            ]
        );
    }

    /// A group's row of a member deleted names the member, with or
    /// without its names released, so the Activity tab shows it to
    /// those who see it alone; another row names none.
    #[test]
    fn names_a_deleted_members_row_names_it_released_or_not() {
        for leave in [Leave::Keep, Leave::Release] {
            let d = member_deleted("hello", leave);
            assert_eq!(deleted_member(&d), Some("hello"), "{d}");
        }
        assert_eq!(
            member_deleted("hello", Leave::Release),
            "member hello deleted; its names released"
        );
        for d in ["{\"members\": []}", "member hello", "hello deleted"] {
            assert_eq!(deleted_member(d), None, "{d}");
        }
    }

    // Lane w (P9f): who publishes a name, kept.
    /// Who publishes a package is read once and kept; a name claimed or
    /// released is seen by the next read, one claimed while a read reads
    /// too (what that read found is not kept for after the claim).
    #[test]
    fn publishers_kept_until_a_name_changes() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let mut js = new("js", Kind::Hosted, json!({}));
        js.format = "npm".into();
        app.create_repo(js, "test").unwrap();
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (n, a, once) = (reads.clone(), app.clone(), Mutex::new(true));
        *app.cache_read.lock().unwrap() = Some(Arc::new(move |w: &str| {
            n.fetch_add(1, Ordering::Relaxed);
            if w == "hello" && std::mem::take(&mut *once.lock().unwrap()) {
                a.engine.claim_name("js", "hello", "test").unwrap();
                a.names_changed();
            }
        }));
        let by = |key: &str| app.published_here("npm", key).unwrap().to_vec();
        assert!(by("acme").is_empty());
        assert!(by("acme").is_empty());
        assert_eq!(reads.load(Ordering::Relaxed), 1, "kept");
        assert!(by("hello").is_empty(), "read before the claim");
        assert_eq!(by("hello"), ["js"]);
        app.engine.claim_name("js", "acme", "test").unwrap();
        app.names_changed();
        assert_eq!(by("acme"), ["js"]);
        app.engine.release_name("js", "acme").unwrap();
        app.names_changed();
        assert!(by("acme").is_empty());
        *app.cache_read.lock().unwrap() = None;
    }
}
