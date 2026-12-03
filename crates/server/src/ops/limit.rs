// SPDX-License-Identifier: AGPL-3.0-only

//! How many requests the server takes at once. The serving listeners
//! share one limit, the server setting `max_requests` (default 256; 0:
//! none), and the management listener has its own, [`MANAGEMENT`], so
//! that the console, the API and `/metrics` stay open while the
//! repositories are swamped. A request counts from its arrival until its
//! answer's headers go out: an upload's body while it is read, a
//! download's body not. One past the limit is answered at once, 503
//! with `Retry-After: 1` (an API path's in the envelope, code
//! `unavailable`), and none of its body is read. The health paths
//! ([`crate::ops::health`]) are outside it. A request refused gives its
//! place back before what is left of its body is read off
//! ([`crate::serving::drain_refused`], outside the limit): a refused
//! body sent slowly holds its connection, not a place. While more than
//! half its pool is taken, a request is marked [`Busy`], and a refusal
//! in its handler then reads none of its body and closes the
//! connection ([`crate::serving::drained`]).
//!
//! On every listener, a request's body whose client sends nothing for
//! [`IDLE`] is cut: the listeners' header timeout ends where the body
//! begins, and a stalled upload would hold its connection (and its
//! place in the limit) for ever.
//!
//! [`App::busy`] is true while the serving listeners use more than half
//! their limit: what may wait (a scrub) rests meanwhile.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::body::{Body, HttpBody};
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, Version, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use pkgpod_base::db::Db;

use crate::App;
use crate::ops::{health, settings};

/// The management listener's limit of requests at once.
pub const MANAGEMENT: usize = 64;

/// How long a request's body may send nothing before it is cut.
pub const IDLE: Duration = Duration::from_secs(60);

/// What a body cut for [`IDLE`] fails with.
const IDLE_CUT: &str = "the client sent nothing of the request's body for 60 seconds";

/// What a request past the limit is told.
pub const BUSY: &str = "the server is busy: try again in a second";

/// How often `max_requests` is read again: a change of it holds within
/// a second.
const REREAD: Duration = Duration::from_secs(1);

/// The least time between two log lines of requests refused.
const SAID_EVERY: Duration = Duration::from_secs(60);

/// A request's mark, taken while its pool was more than half used: a
/// refusal in its handler reads none of its body off.
#[derive(Debug, Clone, Copy)]
pub struct Busy;

/// The requests in flight on some listeners, and those refused.
#[derive(Default)]
pub struct Pool {
    now: AtomicUsize,
    refused: AtomicU64,
    /// Refused since the log last said so.
    unsaid: AtomicU64,
    /// When the log last said so: ms after [`Limits::epoch`], plus one
    /// (0: never).
    said: AtomicU64,
}

/// A place in a [`Pool`], given back when dropped.
pub struct Held<'a>(&'a Pool);

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.now.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Pool {
    /// A place, if fewer than `max` are held (0: no limit); none counts
    /// one refused.
    pub(crate) fn take(&self, max: usize) -> Option<Held<'_>> {
        let mut n = self.now.load(Ordering::Acquire);
        loop {
            if max > 0 && n >= max {
                self.refused.fetch_add(1, Ordering::Relaxed);
                self.unsaid.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            match self
                .now
                .compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(Held(self)),
                Err(m) => n = m,
            }
        }
    }

    /// The requests in flight now.
    pub fn in_flight(&self) -> usize {
        self.now.load(Ordering::Acquire)
    }

    /// The requests refused since the process started.
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }
}

/// The limits of both listeners.
pub struct Limits {
    /// The serving listeners', `max_requests`.
    pub serving: Pool,
    /// The management listener's, [`MANAGEMENT`].
    pub management: Pool,
    /// `max_requests` as last read, and when: ms after `epoch`.
    max: AtomicUsize,
    read: AtomicU64,
    epoch: Instant,
}

impl Limits {
    /// The limits, `max_requests` as `db` has it now.
    pub fn new(db: &Db) -> Limits {
        Limits {
            serving: Pool::default(),
            management: Pool::default(),
            max: AtomicUsize::new(max_requests(db)),
            read: AtomicU64::new(0),
            epoch: Instant::now(),
        }
    }

    fn ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// The serving listeners' limit (0: none): `max_requests`, read
    /// again from `db` when it was read [`REREAD`] ago or more, by one
    /// request alone.
    pub fn max_requests(&self, db: &Db) -> usize {
        let now = self.ms();
        let last = self.read.load(Ordering::Acquire);
        let every = u64::try_from(REREAD.as_millis()).unwrap_or(u64::MAX);
        if now.saturating_sub(last) >= every
            && self
                .read
                .compare_exchange(last, now, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            self.max.store(max_requests(db), Ordering::Release);
        }
        self.max.load(Ordering::Acquire)
    }

    /// Whether the serving listeners use more than half their limit
    /// ([`App::busy`]); never without one.
    pub fn busy(&self) -> bool {
        let max = self.max.load(Ordering::Acquire);
        max > 0 && self.serving.in_flight() * 2 > max
    }

    /// Reads `max_requests` again now.
    #[cfg(test)]
    pub(crate) fn reread(&self, db: &Db) {
        self.max.store(max_requests(db), Ordering::Release);
    }

    /// Says in the log, once a minute at most, how many requests `pool`
    /// (of the `listeners`, limited to `max`) refused since it last did.
    fn tell(&self, pool: &Pool, listeners: &str, max: usize) {
        let now = self.ms() + 1;
        let last = pool.said.load(Ordering::Acquire);
        let every = u64::try_from(SAID_EVERY.as_millis()).unwrap_or(u64::MAX);
        if last != 0 && now.saturating_sub(last) < every {
            return;
        }
        if pool
            .said
            .compare_exchange(last, now, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let n = pool.unsaid.swap(0, Ordering::AcqRel);
        tracing::warn!(
            "{listeners}: {n} requests answered 503 since the last such line, past {max} at once"
        );
    }
}

/// `max_requests` as `db` has it.
fn max_requests(db: &Db) -> usize {
    usize::try_from(settings::MAX_REQUESTS.count(db)).unwrap_or(0)
}

/// The serving listeners' requests: each holds a place in their pool
/// until its answer's headers go out, or is refused at once; its body
/// is cut when idle, and it is marked [`Busy`] past half the pool.
pub async fn serving(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    let max = app.limits.max_requests(&app.db);
    let Some(_held) = app.limits.serving.take(max) else {
        app.limits
            .tell(&app.limits.serving, "serving listeners (max_requests)", max);
        return refused(&req, false);
    };
    next.run(marked(cut_idle(req), &app.limits.serving, max))
        .await
}

/// [`serving`] for the management listener, of its own pool, but for
/// the health paths; an API path is refused in the envelope.
pub async fn management(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    if health::MANAGEMENT_PATHS.contains(&req.uri().path()) {
        return next.run(req).await;
    }
    let Some(_held) = app.limits.management.take(MANAGEMENT) else {
        app.limits
            .tell(&app.limits.management, "management listener", MANAGEMENT);
        let api = req.uri().path().starts_with("/api/");
        return refused(&req, api);
    };
    next.run(marked(cut_idle(req), &app.limits.management, MANAGEMENT))
        .await
}

/// `req`, which holds a place in `pool` (of `max`, 0: no limit),
/// marked [`Busy`] while more than half of it is taken.
fn marked(mut req: Request, pool: &Pool, max: usize) -> Request {
    if max > 0 && pool.in_flight() * 2 > max {
        req.extensions_mut().insert(Busy);
    }
    req
}

/// The answer to `req`, past the limit: 503, `Retry-After: 1`, kept by
/// no cache; in the envelope if `api`. Its body is not read: over HTTP/1
/// the connection then closes.
fn refused(req: &Request, api: bool) -> Response {
    let st = StatusCode::SERVICE_UNAVAILABLE;
    let mut r = if api {
        crate::envelope::shed(st, crate::envelope::code_of(st), BUSY)
    } else {
        (st, format!("{BUSY}\n")).into_response()
    };
    let h = r.headers_mut();
    h.insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if req.version() < Version::HTTP_2 && !req.body().is_end_stream() {
        h.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    r
}

/// `req`, its body cut once its client sends nothing for [`IDLE`].
fn cut_idle(req: Request) -> Request {
    if req.body().is_end_stream() {
        return req;
    }
    let (parts, body) = req.into_parts();
    let wait: pkgpod_proto::body::Wait = Box::new(|| Box::pin(tokio::time::sleep(IDLE)));
    let body = pkgpod_proto::body::cut_idle(pkgpod_proto::body::boxed(body), wait, IDLE_CUT);
    Request::from_parts(parts, Body::new(body))
}

#[cfg(test)]
pub(crate) mod tests {
    use axum::Router;
    use axum::routing::{get, post};
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;

    /// A pool gives places up to its max (0: no limit), counts those it
    /// refuses, and has a place back when it is dropped.
    #[test]
    fn limit_a_pool_refuses_past_its_max() {
        let p = Pool::default();
        let a = p.take(2).unwrap();
        let b = p.take(2).unwrap();
        assert!(p.take(2).is_none());
        assert_eq!((p.in_flight(), p.refused()), (2, 1));
        drop(a);
        let c = p.take(2).unwrap();
        let many: Vec<_> = (0..100).map(|_| p.take(0).unwrap()).collect();
        assert_eq!(p.in_flight(), 102);
        drop((b, c, many));
        assert_eq!((p.in_flight(), p.refused()), (0, 1));
    }

    /// A router whose `/hold` (and `/api/v1/hold`) answers once
    /// `release` is true, and whose other paths at once.
    fn held(release: tokio::sync::watch::Receiver<bool>) -> Router {
        let hold = move || {
            let mut r = release.clone();
            async move {
                let _ = r.wait_for(|v| *v).await;
                "held"
            }
        };
        Router::new()
            .route("/hold", get(hold.clone()))
            .route("/api/v1/hold", get(hold))
            .route("/api/v1/x", get(|| async { "x" }))
            .route("/x", get(|| async { "x" }).post(|| async { "x" }))
            .route("/healthz", get(|| async { "alive" }))
            .route("/readyz", get(|| async { "ready" }))
    }

    fn req(method: &str, path: &str, body: &'static str) -> Request {
        axum::http::Request::builder()
            .method(method)
            .uri(path)
            .body(Body::from(body))
            .unwrap()
    }

    async fn answer(r: &Router, method: &str, path: &str) -> (StatusCode, Response) {
        let a = r.clone().oneshot(req(method, path, "")).await.unwrap();
        (a.status(), a)
    }

    /// Waits until `pool` has `n` in flight.
    async fn in_flight(pool: &Pool, n: usize) {
        let t = std::time::Instant::now();
        while pool.in_flight() != n {
            assert!(t.elapsed() < Duration::from_secs(10), "not {n} in flight");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// The serving listeners take `max_requests` at once: one more is
    /// answered 503 at once, with Retry-After and kept by no cache, and
    /// the connection of one with a body closes; more than half of it in
    /// use is busy; 0 is no limit.
    #[tokio::test(flavor = "multi_thread")]
    async fn limit_serving_refuses_past_max_requests_at_once() {
        let (_d, app) = crate::serving::proxy::tests::app();
        crate::auth::keys::set_setting(&app.db, "max_requests", Some("2")).unwrap();
        app.limits.reread(&app.db);
        let (release, released) = tokio::sync::watch::channel(false);
        let r = held(released).layer(axum::middleware::from_fn_with_state(app.clone(), serving));
        assert_eq!(answer(&r, "GET", "/x").await.0, StatusCode::OK);
        let first = tokio::spawn(r.clone().oneshot(req("GET", "/hold", "")));
        in_flight(&app.limits.serving, 1).await;
        assert!(!app.busy(), "one of two is half");
        let second = tokio::spawn(r.clone().oneshot(req("GET", "/hold", "")));
        in_flight(&app.limits.serving, 2).await;
        assert!(app.busy());

        let (st, a) = answer(&r, "GET", "/x").await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        let h = a.headers();
        assert_eq!(h[header::RETRY_AFTER], "1");
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        assert!(h.get(header::CONNECTION).is_none());
        let body = axum::body::to_bytes(a.into_body(), 1 << 10).await.unwrap();
        assert_eq!(body, format!("{BUSY}\n"));
        let a = r.clone().oneshot(req("POST", "/x", "hello")).await.unwrap();
        assert_eq!(a.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(a.headers()[header::CONNECTION], "close");
        assert_eq!(app.limits.serving.refused(), 2);

        release.send_replace(true);
        for h in [first, second] {
            assert_eq!(h.await.unwrap().unwrap().status(), StatusCode::OK);
        }
        assert_eq!(app.limits.serving.in_flight(), 0);
        assert!(!app.busy());
        assert_eq!(answer(&r, "GET", "/x").await.0, StatusCode::OK);

        // 0: no limit, never busy.
        release.send_replace(false);
        crate::auth::keys::set_setting(&app.db, "max_requests", Some("0")).unwrap();
        app.limits.reread(&app.db);
        let held: Vec<_> = (0..4)
            .map(|_| tokio::spawn(r.clone().oneshot(req("GET", "/hold", ""))))
            .collect();
        in_flight(&app.limits.serving, 4).await;
        assert_eq!(answer(&r, "GET", "/x").await.0, StatusCode::OK);
        assert!(!app.busy());
        release.send_replace(true);
        for h in held {
            assert_eq!(h.await.unwrap().unwrap().status(), StatusCode::OK);
        }
    }

    /// The management listener takes 64 at once, whatever
    /// `max_requests` says: one more is refused, an API path's in the
    /// envelope (code unavailable); the health paths are outside it.
    #[tokio::test(flavor = "multi_thread")]
    async fn limit_management_has_its_own_and_spares_health() {
        let (_d, app) = crate::serving::proxy::tests::app();
        crate::auth::keys::set_setting(&app.db, "max_requests", Some("1")).unwrap();
        app.limits.reread(&app.db);
        let (release, released) = tokio::sync::watch::channel(false);
        let r = held(released).layer(axum::middleware::from_fn_with_state(
            app.clone(),
            management,
        ));
        let held: Vec<_> = (0..MANAGEMENT)
            .map(|i| {
                let path = if i % 2 == 0 { "/hold" } else { "/api/v1/hold" };
                tokio::spawn(r.clone().oneshot(req("GET", path, "")))
            })
            .collect();
        in_flight(&app.limits.management, MANAGEMENT).await;
        assert_eq!(app.limits.serving.in_flight(), 0);

        let (st, a) = answer(&r, "GET", "/api/v1/x").await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(a.headers()[header::RETRY_AFTER], "1");
        assert_eq!(a.headers()[header::CACHE_CONTROL], "no-store");
        let body = axum::body::to_bytes(a.into_body(), 1 << 10).await.unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (&v["code"], &v["class"], &v["error"]),
            (&"unavailable".into(), &"transient".into(), &BUSY.into())
        );
        assert_eq!(v["id"].as_str().unwrap().len(), 12);
        let (st, a) = answer(&r, "GET", "/x").await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(a.into_body(), 1 << 10).await.unwrap();
        assert_eq!(body, format!("{BUSY}\n"));
        for p in ["/healthz", "/readyz"] {
            assert_eq!(answer(&r, "GET", p).await.0, StatusCode::OK, "{p}");
        }
        assert_eq!(app.limits.management.refused(), 2);

        release.send_replace(true);
        for h in held {
            assert_eq!(h.await.unwrap().unwrap().status(), StatusCode::OK);
        }
        assert_eq!(answer(&r, "GET", "/api/v1/x").await.0, StatusCode::OK);
    }

    /// A request's body is cut once its client has sent nothing for 60
    /// seconds; one that sends a little every 50 seconds goes on.
    #[tokio::test(start_paused = true)]
    async fn limit_an_idle_body_is_cut_after_a_minute() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let r = Router::new()
            .route(
                "/up",
                post(|b: Body| async move {
                    let t = tokio::time::Instant::now();
                    match axum::body::to_bytes(b, 1 << 10).await {
                        Ok(b) => (
                            StatusCode::OK,
                            format!("{} {}", b.len(), t.elapsed().as_secs()),
                        ),
                        Err(e) => {
                            // The innermost error: what the body failed with.
                            let mut why = e.to_string();
                            let mut at: Option<&dyn std::error::Error> =
                                std::error::Error::source(&e);
                            while let Some(s) = at {
                                why = s.to_string();
                                at = s.source();
                            }
                            (
                                StatusCode::BAD_REQUEST,
                                format!("{why} {}", t.elapsed().as_secs()),
                            )
                        }
                    }
                }),
            )
            .layer(axum::middleware::from_fn_with_state(app.clone(), serving));
        let send = |gap: u64, parts: usize, then_stall: bool| {
            let s = futures_util::stream::unfold(0, move |i| async move {
                if i == parts {
                    if then_stall {
                        std::future::pending::<()>().await;
                    }
                    return None;
                }
                tokio::time::sleep(Duration::from_secs(gap)).await;
                Some((Ok::<_, std::io::Error>("ab"), i + 1))
            });
            axum::http::Request::builder()
                .method("POST")
                .uri("/up")
                .body(Body::from_stream(s))
                .unwrap()
        };
        let text = |a: Response| async move {
            let st = a.status();
            let b = axum::body::to_bytes(a.into_body(), 1 << 10).await.unwrap();
            (st, String::from_utf8(b.to_vec()).unwrap())
        };
        let a = r.clone().oneshot(send(50, 3, false)).await.unwrap();
        assert_eq!(text(a).await, (StatusCode::OK, "6 150".to_string()));
        let a = r.clone().oneshot(send(10, 1, true)).await.unwrap();
        assert_eq!(
            text(a).await,
            (StatusCode::BAD_REQUEST, format!("{IDLE_CUT} 70"))
        );
    }

    /// A body of one byte, then nothing more, ever, whose second read
    /// (the first after its byte, as a refusal's is read off) sets
    /// `reading`.
    pub(crate) fn watched_body(reading: Arc<std::sync::atomic::AtomicBool>) -> Body {
        use futures_util::StreamExt;
        let first = futures_util::stream::iter([Ok::<_, std::io::Error>(
            axum::body::Bytes::from_static(b"x"),
        )]);
        let then = futures_util::stream::poll_fn(move |_| {
            reading.store(true, Ordering::Release);
            std::task::Poll::<Option<Result<axum::body::Bytes, std::io::Error>>>::Pending
        });
        Body::from_stream(first.chain(then))
    }

    /// Waits until `reading` is set or `answer` has ended; panics after
    /// ten seconds.
    pub(crate) async fn read_off_or_answered<T>(
        reading: &std::sync::atomic::AtomicBool,
        answer: &tokio::task::JoinHandle<T>,
    ) {
        let t = std::time::Instant::now();
        while !reading.load(Ordering::Acquire) && !answer.is_finished() {
            assert!(t.elapsed() < Duration::from_secs(10), "neither");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    /// A refusal in a handler has its body read off, outside the limit,
    /// while at most half the pool is taken; past half, none of it: it
    /// is answered at once, saying the connection closes.
    #[tokio::test(start_paused = true)]
    async fn limit_past_half_the_pool_a_refusal_reads_no_body() {
        let (_d, app) = crate::serving::proxy::tests::app();
        crate::auth::keys::set_setting(&app.db, "max_requests", Some("4")).unwrap();
        app.limits.reread(&app.db);
        let (release, released) = tokio::sync::watch::channel(false);
        let refuse = |req: Request| {
            crate::serving::drained(req, crate::serving::status(StatusCode::UNAUTHORIZED))
        };
        let r = held(released)
            .route("/refuse", axum::routing::put(refuse))
            .layer(axum::middleware::from_fn_with_state(app.clone(), serving))
            .layer(axum::middleware::from_fn(crate::serving::drain_refused));
        let refused = || async {
            use futures_util::StreamExt;
            let coming = futures_util::stream::iter([Ok::<_, std::io::Error>("hello")])
                .chain(futures_util::stream::pending());
            let req = axum::http::Request::builder()
                .method("PUT")
                .uri("/refuse")
                .body(Body::from_stream(coming))
                .unwrap();
            let t = tokio::time::Instant::now();
            let a = r.clone().oneshot(req).await.unwrap();
            assert_eq!(a.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(a.headers()[header::CONNECTION], "close");
            t.elapsed()
        };
        // Two of four taken with it: read off for five seconds.
        let first = tokio::spawn(r.clone().oneshot(req("GET", "/hold", "")));
        in_flight(&app.limits.serving, 1).await;
        assert!(refused().await >= Duration::from_secs(5));
        // Three: none read.
        let second = tokio::spawn(r.clone().oneshot(req("GET", "/hold", "")));
        in_flight(&app.limits.serving, 2).await;
        assert!(refused().await < Duration::from_secs(1));
        release.send_replace(true);
        for h in [first, second] {
            assert_eq!(h.await.unwrap().unwrap().status(), StatusCode::OK);
        }
    }

    /// On the management listener too, a refused request gives its place
    /// back before its body is read off: more refused API uploads that
    /// send their bodies slowly than its limit leave every place free,
    /// and the console's refusal of an upload, a 200 part, is read off
    /// alike.
    #[tokio::test(flavor = "multi_thread")]
    async fn limit_management_refused_bodies_are_read_off_outside_it() {
        use std::sync::atomic::AtomicBool;
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "f".into(),
            format: "files".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: None,
            settings: serde_json::json!({}),
        };
        app.engine.create_repo(n, "test").unwrap();
        let ro = app.auth.create_user("ro", "ro-password", false).unwrap();
        app.auth
            .grant("f", "user:ro", crate::auth::Role::Read)
            .unwrap();
        let (sid, csrf) = app.auth.create_session(&ro).unwrap();
        let r = crate::web::router(app.clone());
        let send = |path: &str, session: bool, body: Body| {
            let mut req = axum::http::Request::builder().method("POST").uri(path);
            if session {
                req = req
                    .header(header::COOKIE, format!("pkgpod_session={sid}"))
                    .header("x-csrf-token", csrf.as_str());
            }
            tokio::spawn(r.clone().oneshot(req.body(body).unwrap()))
        };
        let mut sent = Vec::new();
        for i in 0..MANAGEMENT + 6 {
            let (path, session, want) = if i == MANAGEMENT {
                ("/c/r/f/upload", true, StatusCode::OK)
            } else {
                (
                    "/api/v1/repos/f/upload?filename=b.bin",
                    false,
                    StatusCode::UNAUTHORIZED,
                )
            };
            let reading = Arc::new(AtomicBool::new(false));
            let answer = send(path, session, watched_body(reading.clone()));
            read_off_or_answered(&reading, &answer).await;
            assert!(
                !answer.is_finished(),
                "{i} {path}: answered before read off"
            );
            assert_eq!(app.limits.management.in_flight(), 0, "{i} {path}");
            sent.push((path, want, answer));
        }
        let a = r.clone().oneshot(req("GET", "/api/v1/repos", "")).await;
        assert_eq!(a.unwrap().status(), StatusCode::OK);
        assert_eq!(app.limits.management.refused(), 0);
        for (path, want, answer) in sent {
            let a = answer.await.unwrap().unwrap();
            assert_eq!(a.status(), want, "{path}");
            assert_eq!(a.headers()[header::CONNECTION], "close", "{path}");
        }
    }
}
