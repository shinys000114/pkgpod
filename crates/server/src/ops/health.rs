// SPDX-License-Identifier: AGPL-3.0-only

//! Whether the server is up, and ready to serve: `/healthz` and
//! `/readyz` on the management listener, `/.well-known/pkgpod/healthz`
//! and `/.well-known/pkgpod/readyz` on every serving listener, whatever
//! the host (a repository may be named healthz; the prefix is the
//! badges'). Neither needs a login, neither counts toward the limit of
//! requests at once ([`crate::ops::limit`]), and no cache keeps either
//! (`no-store`).
//!
//! healthz is 200 while the process answers. readyz is 503 while the
//! listener it answers on is not ready, and 200 otherwise, `ok`, or
//! `degraded` while the server serves all but some: why is one or more
//! of [`REASONS`]. Each listener judges its own: a serving listener not
//! listening is not ready on its own readyz alone, and degraded on the
//! others' and the management listener's ([`Here`]); the server
//! stopping or its database not read is not ready on every one. Anyone
//! is told the state's word and the reasons' codes; a server admin, on
//! the management listener, also what each is about (a listener's, a
//! storage's name, a disk's figures) and the requests in flight. readyz
//! never checks a password (slow on purpose, and outside the limit it
//! would fill the blocking threads): the serving listeners' readyz
//! answers every caller alike, credentials or none, and the management
//! one's takes a token or a console session, Basic credentials being
//! as none.
//! What readyz finds (a read of the database) is kept [`KEPT`]
//! ([`Kept`]), on every listener, as anyone may ask it at any rate; the
//! requests in flight are told as they are. A token refused is
//! answered `no-store` too.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

use crate::App;
use crate::api::Who;
use crate::ops::{disk, limit, listeners};

/// The health paths of the management listener.
pub const MANAGEMENT_PATHS: [&str; 2] = ["/healthz", "/readyz"];

/// The health paths of the serving listeners.
pub const SERVING_PATHS: [&str; 2] = ["/.well-known/pkgpod/healthz", "/.well-known/pkgpod/readyz"];

/// Every reason readyz gives, in the order it gives them, each with
/// what it makes readyz answer ([`Effect`]):
///
/// - `stopping`: the server is stopping;
/// - `database`: its database cannot be read;
/// - `listener_starting`: an enabled serving listener does not listen
///   yet (its address may be in use a while);
/// - `listener_failed`: one could not listen;
/// - `read_only`: kept for a maintenance mode that refuses writes and
///   serves reads; nothing gives it yet;
/// - `storage_offline`: a storage is offline (its repositories answer
///   503, the others serve);
/// - `disk_refuse`, `disk_warn`: a disk the server writes to is past
///   `disk_refuse_percent` (no new bytes go there) or
///   `disk_warn_percent`.
pub const REASONS: [(&str, Effect); 8] = [
    ("stopping", Effect::Down),
    ("database", Effect::Down),
    ("listener_starting", Effect::DownOnItsListener),
    ("listener_failed", Effect::DownOnItsListener),
    ("read_only", Effect::Degraded),
    ("storage_offline", Effect::Degraded),
    ("disk_refuse", Effect::Degraded),
    ("disk_warn", Effect::Degraded),
];

/// What a reason makes readyz answer.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Effect {
    /// Not ready (503), on every listener.
    Down,
    /// Not ready on the serving listener it is about, degraded (200) on
    /// the others and the management listener ([`Here`]).
    DownOnItsListener,
    /// Degraded (200).
    Degraded,
}

/// The listener readyz answers on: a serving listener's start or
/// failure is not ready on its own, degraded on the others.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Here<'a> {
    /// The management listener: every serving listener is another.
    Management,
    /// Serving listener `name` ([`on_listener`]). A serving router not
    /// started as a listener (`None`: tests) takes every one for its
    /// own.
    Serving(Option<&'a str>),
}

/// The serving listener a request came to ([`on_listener`]).
#[derive(Clone)]
struct Listening(Arc<str>);

/// `router`, a serving router ([`crate::serving::router`]), as serving
/// listener `name`'s: its readyz judges that listener ([`Here`]).
pub fn on_listener(router: axum::Router, name: &str) -> axum::Router {
    router.layer(axum::Extension(Listening(name.into())))
}

/// How long readyz waits for its checks (a read of the database).
const WAIT: Duration = Duration::from_secs(5);

/// How long readyz keeps what it found.
pub const KEPT: Duration = Duration::from_secs(1);

/// What readyz last found ([`ready_now`]), on any listener, and when:
/// found again once it is [`KEPT`] old, by one request while the others
/// wait for it.
#[derive(Default)]
pub struct Kept(tokio::sync::Mutex<Option<(Instant, Vec<Why>)>>);

impl Kept {
    /// Tests: what is kept made `age` old.
    #[cfg(test)]
    pub(crate) fn set_age(&self, age: Duration) {
        if let Some((at, _)) = &mut *self.0.try_lock().unwrap() {
            *at = Instant::now() - age;
        }
    }
}

/// One reason the server is not ready, or degraded: its code (one of
/// [`REASONS`]) and what a server admin is told of it.
#[derive(Debug, Clone, PartialEq)]
pub struct Why {
    pub code: &'static str,
    pub about: Map<String, Value>,
}

impl Why {
    fn new(code: &'static str) -> Why {
        debug_assert!(REASONS.iter().any(|(c, _)| *c == code), "{code}");
        Why {
            code,
            about: Map::new(),
        }
    }

    fn with(mut self, key: &str, v: impl Into<Value>) -> Why {
        self.about.insert(key.to_string(), v.into());
        self
    }

    /// Where its code is in [`REASONS`], and what it makes readyz answer.
    fn rank(&self) -> (usize, Effect) {
        REASONS
            .iter()
            .enumerate()
            .find(|(_, (c, _))| *c == self.code)
            .map_or((REASONS.len(), Effect::Degraded), |(i, (_, e))| (i, *e))
    }

    /// Whether it makes readyz on `here` not ready.
    fn down(&self, here: Here) -> bool {
        match (self.rank().1, here) {
            (Effect::Down, _) => true,
            (Effect::Degraded, _) | (Effect::DownOnItsListener, Here::Management) => false,
            (Effect::DownOnItsListener, Here::Serving(None)) => true,
            (Effect::DownOnItsListener, Here::Serving(Some(name))) => {
                self.about.get("listener").and_then(Value::as_str) == Some(name)
            }
        }
    }
}

/// Why the server is not ready, or degraded, now: none when it is ok.
/// Blocking: it reads the database.
pub fn ready(app: &App) -> Vec<Why> {
    let mut why = Vec::new();
    if app.stopping() {
        why.push(Why::new("stopping"));
    }
    let database = |e: &dyn std::fmt::Display| Why::new("database").with("error", e.to_string());
    match listeners::list(&app.db) {
        Ok(all) => {
            for l in all.iter().filter(|l| l.enabled) {
                if app.listeners.is_running(&l.name) {
                    continue;
                }
                let w = match app.listeners.error(&l.name) {
                    Some(e) => Why::new("listener_failed").with("error", e),
                    None => Why::new("listener_starting"),
                };
                why.push(
                    w.with("listener", l.name.clone())
                        .with("addr", l.addr.clone()),
                );
            }
        }
        Err(e) => why.push(database(&e)),
    }
    match app.engine.storage_list() {
        Ok(all) => {
            for s in all {
                if let Some(e) = s.offline {
                    why.push(
                        Why::new("storage_offline")
                            .with("storage", s.name)
                            .with("error", e),
                    );
                }
            }
        }
        Err(e) if !why.iter().any(|w| w.code == "database") => why.push(database(&e)),
        Err(_) => {}
    }
    let r = app.disk.reading();
    for f in &r.fs {
        let (code, limit) = match f.state {
            disk::DiskState::Ok => continue,
            disk::DiskState::Warn => ("disk_warn", r.warn),
            disk::DiskState::Refuse => ("disk_refuse", r.refuse),
        };
        why.push(
            Why::new(code)
                .with("of", f.names())
                .with("used", f.used)
                .with("limit", limit)
                .with("free", f.free),
        );
    }
    why.sort_by_key(|w| w.rank().0);
    why
}

/// [`ready`], off the async threads, given [`WAIT`] at most: checks that
/// take longer are the database's (or the server's) not answering.
async fn ready_now(app: &Arc<App>) -> Vec<Why> {
    let a = app.clone();
    let failed =
        match tokio::time::timeout(WAIT, tokio::task::spawn_blocking(move || ready(&a))).await {
            Ok(Ok(why)) => return why,
            Ok(Err(e)) => {
                tracing::error!("readyz: the checks failed: {e}");
                "the checks failed".to_string()
            }
            Err(_) => format!("the checks did not end within {} seconds", WAIT.as_secs()),
        };
    let mut why = vec![Why::new("database").with("error", failed)];
    if app.stopping() {
        why.insert(0, Why::new("stopping"));
    }
    why
}

/// [`ready_now`] as found within [`KEPT`], kept in `app` ([`Kept`]):
/// readyz reads the database once a second at most, however often it
/// is asked on any listener. The server stopping is told at once.
async fn ready_kept(app: &Arc<App>) -> Vec<Why> {
    let mut why = {
        let mut kept = app.ready.0.lock().await;
        match &*kept {
            Some((at, why)) if at.elapsed() < KEPT => why.clone(),
            _ => {
                let why = ready_now(app).await;
                *kept = Some((Instant::now(), why.clone()));
                why
            }
        }
    };
    if app.stopping() && why.first().is_none_or(|w| w.code != "stopping") {
        why.insert(0, Why::new("stopping"));
    }
    why
}

/// readyz's answer of `why` on `here`: 503 if one of them makes that
/// listener not ready, else 200; `admin` is also told what each is
/// about, and the requests in flight.
pub fn answer(app: &App, why: &[Why], here: Here, admin: bool) -> Response {
    let down = why.iter().any(|w| w.down(here));
    let state = if down {
        "unavailable"
    } else if why.is_empty() {
        "ok"
    } else {
        "degraded"
    };
    let mut codes: Vec<&str> = why.iter().map(|w| w.code).collect();
    codes.dedup();
    let mut v = json!({"status": state, "reasons": codes});
    if admin {
        let details: Vec<Value> = why
            .iter()
            .map(|w| {
                let mut o = Map::new();
                o.insert("reason".into(), w.code.into());
                o.extend(w.about.clone());
                Value::Object(o)
            })
            .collect();
        v["details"] = json!(details);
        let pool = |p: &limit::Pool, max: usize| json!({"in_flight": p.in_flight(), "limit": max, "refused": p.refused()});
        v["requests"] = json!({
            "serving": pool(&app.limits.serving, app.limits.max_requests(&app.db)),
            "management": pool(&app.limits.management, limit::MANAGEMENT),
        });
    }
    let st = if down {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    unkept((st, Json(v)).into_response())
}

/// `r`, kept by no cache.
fn unkept(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// healthz: the process answers.
fn alive() -> Response {
    unkept(Json(json!({"status": "ok"})).into_response())
}

/// `/healthz` on the management listener.
pub async fn healthz() -> Response {
    alive()
}

/// `/readyz` on the management listener, which judges that listener
/// ([`Here::Management`]): a server admin (a token, or a console
/// session) is told more. No password is checked: Basic
/// credentials are as none. A token refused is answered as the API
/// refuses it, kept by no cache.
pub async fn readyz(State(app): State<Arc<App>>, mut parts: Parts) -> Response {
    let basic = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.as_bytes().get(..6))
        .is_some_and(|v| v.eq_ignore_ascii_case(b"basic "));
    if basic {
        parts.headers.remove(header::AUTHORIZATION);
    }
    let c = match Who::from_request_parts(&mut parts, &app).await {
        Ok(Who(c)) => c,
        Err(e) => return unkept(e.into_response()),
    };
    let why = ready_kept(&app).await;
    answer(&app, &why, Here::Management, c.is_admin())
}

/// The serving listeners' health paths ([`SERVING_PATHS`]), answered before
/// anything else looks at the request, the same to every caller (no
/// credentials are read), readyz judging the listener asked
/// ([`on_listener`]); the rest goes on to `next`.
pub async fn serving(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    let Some(i) = SERVING_PATHS.iter().position(|p| *p == req.uri().path()) else {
        return next.run(req).await;
    };
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        let mut r = unkept(crate::serving::status(StatusCode::METHOD_NOT_ALLOWED));
        r.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return r;
    }
    if i == 0 {
        return alive();
    }
    let here = req.extensions().get::<Listening>().map(|l| l.0.clone());
    let why = ready_kept(&app).await;
    answer(&app, &why, Here::Serving(here.as_deref()), false)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::Ordering;

    use axum::body::Body;
    use tower::ServiceExt;

    use super::*;

    fn codes(why: &[Why]) -> Vec<&'static str> {
        why.iter().map(|w| w.code).collect()
    }

    /// The disks as read: every filesystem `used` percent full.
    fn disks(app: &App, used: u64) {
        app.disk.set_reader(Arc::new(move |_: &Path| {
            Ok(disk::Stat {
                id: 1,
                blocks: 100,
                avail: 100 - used,
                frsize: 4096,
            })
        }));
        app.disk.sample(app);
    }

    /// readyz's reasons: a listener not listening, the server stopping,
    /// a database not read make it not ready; a storage offline and a
    /// disk past a threshold degraded; each in the order of [`REASONS`].
    #[test]
    fn health_ready_says_why() {
        let (d, app) = crate::serving::proxy::tests::app();
        // The default listener, enabled, not started here.
        let why = ready(&app);
        assert_eq!(codes(&why), ["listener_starting"]);
        assert_eq!(why[0].about["listener"], "default");
        assert_eq!(why[0].about["addr"], "127.0.0.1:8080");
        listeners::remove(&app.db, "default").unwrap();
        assert_eq!(ready(&app), []);

        disks(&app, 90);
        let why = ready(&app);
        assert_eq!(codes(&why), ["disk_warn"]);
        let about = &why[0].about;
        assert_eq!(
            (&about["of"], &about["used"], &about["limit"]),
            (
                &json!("storage main and the data directory"),
                &json!(90),
                &json!(85)
            )
        );
        disks(&app, 96);
        assert_eq!(codes(&ready(&app)), ["disk_refuse"]);
        disks(&app, 10);
        assert_eq!(ready(&app), []);

        app.engine
            .set_storage("big", &d.path().join("big"), false)
            .unwrap();
        std::fs::remove_file(d.path().join("big").join(pkgpod_engine::MARK)).unwrap();
        app.engine.check_storages().unwrap();
        disks(&app, 90);
        app.stopping.store(true, Ordering::Relaxed);
        let why = ready(&app);
        assert_eq!(codes(&why), ["stopping", "storage_offline", "disk_warn"]);
        assert_eq!(why[1].about["storage"], "big");
        app.stopping.store(false, Ordering::Relaxed);

        app.db
            .write(|tx| tx.execute("DROP TABLE listeners", []))
            .unwrap();
        let why = ready(&app);
        assert_eq!(codes(&why), ["database", "storage_offline", "disk_warn"]);
        for (code, _) in REASONS {
            Why::new(code);
        }
    }

    /// What readyz answers: 503 while not ready, else 200, ok or
    /// degraded; anyone the codes alone, a server admin what they are
    /// about and the requests in flight; kept by no cache. A serving
    /// listener not listening is not ready on its own readyz alone (on
    /// every one for a router not started as a listener), degraded on
    /// the others and the management listener; the server stopping and
    /// its database not read are not ready on all.
    #[test]
    fn health_ready_tells_admins_more() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let read = |r: Response| {
            let st = r.status().as_u16();
            assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
            let rt = tokio::runtime::Runtime::new().unwrap();
            let b = rt
                .block_on(axum::body::to_bytes(r.into_body(), 1 << 16))
                .unwrap();
            (st, serde_json::from_slice::<Value>(&b).unwrap())
        };
        let (st, v) = read(answer(&app, &[], Here::Management, false));
        assert_eq!((st, v), (200, json!({"status": "ok", "reasons": []})));
        let offline = |n: &str| {
            Why::new("storage_offline")
                .with("storage", n)
                .with("error", "not mounted")
        };
        let why = [offline("big"), offline("hdd")];
        let here = Here::Serving(Some("default"));
        let (st, v) = read(answer(&app, &why, here, false));
        let codes = json!({"status": "degraded", "reasons": ["storage_offline"]});
        assert_eq!((st, v), (200, codes));
        let (st, v) = read(answer(&app, &why, Here::Management, true));
        assert_eq!((st, &v["status"]), (200, &json!("degraded")));
        assert_eq!(
            v["details"],
            json!([
                {"reason": "storage_offline", "storage": "big", "error": "not mounted"},
                {"reason": "storage_offline", "storage": "hdd", "error": "not mounted"},
            ])
        );
        assert_eq!(
            v["requests"],
            json!({
                "serving": {"in_flight": 0, "limit": 256, "refused": 0},
                "management": {"in_flight": 0, "limit": 64, "refused": 0},
            })
        );
        let failed = Why::new("listener_failed")
            .with("listener", "public")
            .with("error", "address in use");
        let why = [failed.clone(), offline("big")];
        let reasons = json!(["listener_failed", "storage_offline"]);
        for (here, st, state) in [
            (Here::Serving(Some("public")), 503, "unavailable"),
            (Here::Serving(None), 503, "unavailable"),
            (Here::Serving(Some("default")), 200, "degraded"),
            (Here::Management, 200, "degraded"),
        ] {
            let v = read(answer(&app, &why, here, false));
            let want = json!({"status": state, "reasons": reasons});
            assert_eq!(v, (st, want), "{here:?}");
        }
        let (st, v) = read(answer(&app, &why, Here::Management, true));
        assert_eq!((st, &v["status"]), (200, &json!("degraded")));
        assert_eq!(
            v["details"][0],
            json!({"reason": "listener_failed", "listener": "public", "error": "address in use"})
        );
        for down in [Why::new("stopping"), Why::new("database")] {
            let why = [down, failed.clone()];
            for here in [
                Here::Serving(Some("default")),
                Here::Serving(None),
                Here::Management,
            ] {
                let (st, v) = read(answer(&app, &why, here, false));
                assert_eq!((st, &v["status"]), (503, &json!("unavailable")), "{here:?}");
            }
        }
    }

    /// Each serving listener's readyz judges its own start: the default
    /// listener, enabled and not started here, is not ready on its own,
    /// degraded on another's and on the management listener (told by
    /// name to a server admin there); the server stopping is not ready
    /// on every one.
    #[tokio::test(flavor = "multi_thread")]
    async fn health_each_listener_judges_its_own_start() {
        let (_d, app) = crate::serving::proxy::tests::app();
        app.auth.create_user("boss", "boss-password", true).unwrap();
        let (token, _) = app
            .auth
            .create_token(
                "boss",
                "ready",
                &[],
                crate::auth::Role::Admin,
                None,
                crate::auth::TokenKind::User,
            )
            .unwrap();
        let ask = |name: &str| {
            let r = on_listener(crate::serving::router(app.clone()), name);
            let req = axum::http::Request::builder()
                .uri("/.well-known/pkgpod/readyz")
                .header(header::HOST, "apt.example.org")
                .body(Body::empty())
                .unwrap();
            async move {
                let a = r.oneshot(req).await.unwrap();
                let st = a.status();
                let b = axum::body::to_bytes(a.into_body(), 1 << 16).await.unwrap();
                (st, serde_json::from_slice::<Value>(&b).unwrap())
            }
        };
        let starting = |state: &str| json!({"status": state, "reasons": ["listener_starting"]});
        let (st, v) = ask("default").await;
        assert_eq!(
            (st, v),
            (StatusCode::SERVICE_UNAVAILABLE, starting("unavailable"))
        );
        let (st, v) = ask("public").await;
        assert_eq!((st, v), (StatusCode::OK, starting("degraded")));
        let (st, v) = ask_ready(&app, "/readyz", None, None).await;
        assert_eq!((st, v), (StatusCode::OK, starting("degraded")));
        let admin = format!("Bearer {token}");
        let (st, v) = ask_ready(&app, "/readyz", Some(&admin), None).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let d = &v["details"][0];
        assert_eq!(
            (&d["reason"], &d["listener"], &d["addr"]),
            (
                &json!("listener_starting"),
                &json!("default"),
                &json!("127.0.0.1:8080")
            )
        );
        app.stopping
            .store(true, std::sync::atomic::Ordering::Relaxed);
        for name in ["default", "public"] {
            let (st, v) = ask(name).await;
            assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{name}: {v}");
            assert_eq!(v["reasons"][0], "stopping", "{name}: {v}");
        }
        let (st, _) = ask_ready(&app, "/readyz", None, None).await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// On a serving listener, on every host: healthz and readyz before
    /// anything else, GET or HEAD alone; another path goes on. What
    /// readyz found is kept a second, but for the server stopping.
    /// Credentials are not read (see
    /// `limit_readyz_checks_no_password_on_either_listener`).
    #[tokio::test(flavor = "multi_thread")]
    async fn health_on_serving_listeners() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let r = on_listener(crate::serving::router(app.clone()), "default");
        let ask = |method: &str, path: &str| {
            let req = axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, "apt.example.org")
                .body(Body::empty())
                .unwrap();
            r.clone().oneshot(req)
        };
        let a = ask("GET", "/.well-known/pkgpod/healthz").await.unwrap();
        assert_eq!(a.status(), StatusCode::OK);
        assert_eq!(a.headers()[header::CACHE_CONTROL], "no-store");
        // The default listener, this one, is not started here: not
        // ready.
        let a = ask("GET", "/.well-known/pkgpod/readyz").await.unwrap();
        assert_eq!(a.status(), StatusCode::SERVICE_UNAVAILABLE);
        let b = axum::body::to_bytes(a.into_body(), 1 << 16).await.unwrap();
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(
            v,
            json!({"status": "unavailable", "reasons": ["listener_starting"]})
        );
        // What was found is kept a second: then found again.
        listeners::remove(&app.db, "default").unwrap();
        app.ready.set_age(Duration::ZERO);
        let a = ask("HEAD", "/.well-known/pkgpod/readyz").await.unwrap();
        assert_eq!(a.status(), StatusCode::SERVICE_UNAVAILABLE);
        app.ready.set_age(KEPT);
        let a = ask("HEAD", "/.well-known/pkgpod/readyz").await.unwrap();
        assert_eq!(a.status(), StatusCode::OK);
        // The server stopping is told at once.
        app.stopping
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let a = ask("GET", "/.well-known/pkgpod/readyz").await.unwrap();
        assert_eq!(a.status(), StatusCode::SERVICE_UNAVAILABLE);
        let b = axum::body::to_bytes(a.into_body(), 1 << 16).await.unwrap();
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v, json!({"status": "unavailable", "reasons": ["stopping"]}));
        app.stopping
            .store(false, std::sync::atomic::Ordering::Relaxed);
        let a = ask("PUT", "/.well-known/pkgpod/readyz").await.unwrap();
        assert_eq!(a.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(a.headers()[header::ALLOW], "GET, HEAD");
        let a = ask("GET", "/.well-known/pkgpod/readyz/").await.unwrap();
        assert_eq!(a.status(), StatusCode::NOT_FOUND);
    }

    /// readyz's answer on the serving listeners (`/.well-known/...`)
    /// or the management one (`/readyz`), sent `auth` and `cookie` if
    /// given: its status and JSON.
    async fn ask_ready(
        app: &Arc<App>,
        path: &str,
        auth: Option<&str>,
        cookie: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut req = axum::http::Request::builder()
            .uri(path)
            .header(header::HOST, "apt.example.org");
        if let Some(a) = auth {
            req = req.header(header::AUTHORIZATION, a);
        }
        if let Some(c) = cookie {
            req = req.header(header::COOKIE, c);
        }
        let req = req.body(Body::empty()).unwrap();
        let r = if path == "/readyz" {
            crate::web::router(app.clone())
        } else {
            crate::serving::router(app.clone())
        };
        let a = r.oneshot(req).await.unwrap();
        let st = a.status();
        assert_eq!(a.headers()[header::CACHE_CONTROL], "no-store", "{path}");
        let b = axum::body::to_bytes(a.into_body(), 1 << 16).await.unwrap();
        (st, serde_json::from_slice(&b).unwrap())
    }

    /// readyz never checks a password: Basic credentials are as none on
    /// both listeners, a wrong password neither refused nor counted
    /// toward a lock, a right one telling no more; the serving
    /// listeners answer every caller alike, and the management one
    /// tells a server admin more for a token or a console session.
    #[tokio::test(flavor = "multi_thread")]
    async fn limit_readyz_checks_no_password_on_either_listener() {
        use base64::Engine;
        let (_d, app) = crate::serving::proxy::tests::app();
        listeners::remove(&app.db, "default").unwrap();
        let boss = app.auth.create_user("boss", "boss-password", true).unwrap();
        let (token, _) = app
            .auth
            .create_token(
                "boss",
                "ready",
                &[],
                crate::auth::Role::Admin,
                None,
                crate::auth::TokenKind::User,
            )
            .unwrap();
        let (sid, _) = app.auth.create_session(&boss).unwrap();
        let basic = |pw: &str| {
            let b = base64::engine::general_purpose::STANDARD.encode(format!("boss:{pw}"));
            format!("Basic {b}")
        };
        let ok = json!({"status": "ok", "reasons": []});
        let (wrong, right) = (basic("not-the-password"), basic("boss-password"));
        let bearer = format!("Bearer {token}");
        let cookie = format!("pkgpod_session={sid}");
        for path in ["/readyz", "/.well-known/pkgpod/readyz"] {
            for _ in 0..12 {
                let a = ask_ready(&app, path, Some(&wrong), None).await;
                assert_eq!(a, (StatusCode::OK, ok.clone()), "{path}");
            }
            let a = ask_ready(&app, path, Some(&right), None).await;
            assert_eq!(a, (StatusCode::OK, ok.clone()), "{path}");
        }
        // None of them was a failed login: the password still logs in.
        assert!(app.auth.login("boss", "boss-password", "api", "").is_ok());

        let path = "/.well-known/pkgpod/readyz";
        for auth in [bearer.as_str(), "Bearer hello", "hello"] {
            let a = ask_ready(&app, path, Some(auth), Some(&cookie)).await;
            assert_eq!(a, (StatusCode::OK, ok.clone()), "{auth}");
        }
        for (auth, cookie) in [(Some(bearer.as_str()), None), (None, Some(cookie.as_str()))] {
            let (st, v) = ask_ready(&app, "/readyz", auth, cookie).await;
            assert_eq!((st, &v["details"]), (StatusCode::OK, &json!([])), "{v}");
            assert_eq!(v["requests"]["management"]["limit"], 64, "{v}");
        }
        // A Basic password is no session's either.
        let (_, v) = ask_ready(&app, "/readyz", Some(&right), Some(&cookie)).await;
        assert_eq!(v["details"], json!([]), "{v}");
        let (st, v) = ask_ready(&app, "/readyz", Some("Bearer hello"), None).await;
        assert_eq!(
            (st, &v["code"]),
            (StatusCode::UNAUTHORIZED, &json!("unauthorized"))
        );
    }

    /// The management listener's readyz keeps what it found a second, as
    /// the serving listeners' does (one finding for both), a server
    /// admin's details too; the requests in flight are told as they
    /// are, and the server stopping at once.
    #[tokio::test(flavor = "multi_thread")]
    async fn limit_readyz_on_the_management_listener_is_kept_a_second() {
        let (_d, app) = crate::serving::proxy::tests::app();
        app.auth.create_user("boss", "boss-password", true).unwrap();
        let (token, _) = app
            .auth
            .create_token(
                "boss",
                "ready",
                &[],
                crate::auth::Role::Admin,
                None,
                crate::auth::TokenKind::User,
            )
            .unwrap();
        let admin = format!("Bearer {token}");
        let (st, v) = ask_ready(&app, "/readyz", Some(&admin), None).await;
        assert_eq!((st, &v["status"]), (StatusCode::OK, &json!("degraded")));
        assert_eq!(v["details"][0]["listener"], "default", "{v}");
        // The default listener is not started here: removed, it is
        // found so a second later, on either listener (a serving router
        // not started as a listener takes it for its own).
        listeners::remove(&app.db, "default").unwrap();
        app.ready.set_age(Duration::ZERO);
        let (st, v) = ask_ready(&app, "/readyz", Some(&admin), None).await;
        assert_eq!((st, &v["status"]), (StatusCode::OK, &json!("degraded")));
        assert_eq!(v["details"][0]["listener"], "default", "{v}");
        let (st, _) = ask_ready(&app, "/.well-known/pkgpod/readyz", None, None).await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        app.ready.set_age(KEPT);
        let (st, v) = ask_ready(&app, "/readyz", Some(&admin), None).await;
        assert_eq!((st, &v["details"]), (StatusCode::OK, &json!([])), "{v}");
        assert_eq!(v["status"], "ok", "{v}");
        let (st, _) = ask_ready(&app, "/.well-known/pkgpod/readyz", None, None).await;
        assert_eq!(st, StatusCode::OK);
        // The requests in flight as they are.
        let held = app.limits.management.take(limit::MANAGEMENT).unwrap();
        let (_, v) = ask_ready(&app, "/readyz", Some(&admin), None).await;
        assert_eq!(v["requests"]["management"]["in_flight"], 1, "{v}");
        drop(held);
        app.stopping
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let (st, v) = ask_ready(&app, "/readyz", None, None).await;
        let stopping = json!({"status": "unavailable", "reasons": ["stopping"]});
        assert_eq!((st, v), (StatusCode::SERVICE_UNAVAILABLE, stopping));
    }
}
