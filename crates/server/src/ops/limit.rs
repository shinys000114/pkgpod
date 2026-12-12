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
//! ([`crate::ops::health`]) are outside it.
//!
//! Within the management listener's limit, one client address holds
//! [`PER_ADDRESS`] places at most ([`PerAddress`]), so that a few
//! clients that dribble login forms and dial again do not keep the
//! console, the API and `/metrics` at 503; one more from it is refused
//! alike, at once. The address is the one failed logins are counted by
//! ([`lockout::client_addr`]: the peer's, or behind a proxy
//! `trusted_proxies` lists, the one it says; an IPv6 one's /64). Without
//! `trusted_proxies` the cap is off: behind a proxy every request would
//! be the proxy's one address (the log says so once, at the first
//! request with `X-Forwarded-For`).
//!
//! A request refused gives its
//! place back before what is left of its body is read off
//! (`crate::serving::drain_refused`, outside the limit): a refused
//! body sent slowly holds its connection, not a place. While more than
//! half its pool is taken, a request is marked [`Busy`], and a refusal
//! in its handler then reads none of its body and closes the
//! connection (`crate::serving::drained`).
//!
//! On every listener, a request's body whose client sends nothing for
//! [`IDLE`] is cut: the listeners' header timeout ends where the body
//! begins, and a stalled upload would hold its connection (and its
//! place in the limit) for ever.
//!
//! A body read before its caller is known, the console's login form,
//! the API's login or an OIDC token's exchange, must come whole within
//! [`ANONYMOUS_TIME`]
//! and be no larger than its most ([`LOGIN_BODY`], [`TOKEN_BODY`]): else
//! it is answered 408 or 413 ([`small_body`]). A client that sends a
//! byte now and then, never idle for [`IDLE`], so holds its place for
//! seconds, not for ever. An API change by no caller is refused before
//! its body is read ([`crate::api::Who`]).
//!
//! [`App::busy`] is true while the serving listeners use more than half
//! their limit: what may wait (a scrub) rests meanwhile.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::body::{Body, HttpBody};
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, Version, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use pkgpod_base::db::Db;

use crate::App;
use crate::auth::lockout::{self, Nets};
use crate::ops::{health, settings};

/// The management listener's limit of requests at once.
pub const MANAGEMENT: usize = 64;

/// The management listener's limit of requests at once from one client
/// address, within [`MANAGEMENT`].
pub const PER_ADDRESS: usize = 8;

/// How long a request's body may send nothing before it is cut.
pub const IDLE: Duration = Duration::from_secs(60);

/// What a body cut for [`IDLE`] fails with.
const IDLE_CUT: &str = "the client sent nothing of the request's body for 60 seconds";

/// How long a body read before its caller is known may take to come
/// whole ([`small_body`]): a form or a token sent by a program or a
/// browser takes a fraction of a second, a slow link a few.
pub const ANONYMOUS_TIME: Duration = Duration::from_secs(10);

/// What a body that did not come whole in [`ANONYMOUS_TIME`] is told.
const SLOW: &str = "the request's body did not come whole within 10 seconds";

/// The most of a console login form ([`small_body`]): a user's name, a
/// password and the form's token, a few hundred bytes, with room to
/// spare.
pub const LOGIN_BODY: usize = 16 << 10;

/// The most of an OIDC token's exchange ([`small_body`]): a CI's token
/// (a JWT of one to a few kilobytes, more with many claims) and a
/// rule's name.
pub const TOKEN_BODY: usize = 64 << 10;

/// What a request past the limit is told.
pub const BUSY: &str = "the server is busy: try again in a second";

/// What a request past [`PER_ADDRESS`] is told.
pub const CROWDED: &str =
    "too many requests at once from this client address: try again in a second";

/// How often `max_requests` is read again: a change of it holds within
/// a second.
const REREAD: Duration = Duration::from_secs(1);

/// The least time between two log lines of requests refused.
const SAID_EVERY: Duration = Duration::from_secs(60);

/// A request's mark, taken while its pool was more than half used: a
/// refusal in its handler reads none of its body off.
#[derive(Debug, Clone, Copy)]
pub struct Busy;

/// Requests refused, and when the log last said so ([`Limits::tell`]).
#[derive(Default)]
struct Refusals {
    total: AtomicU64,
    /// Refused since the log last said so.
    unsaid: AtomicU64,
    /// When the log last said so: ms after [`Limits::epoch`], plus one
    /// (0: never).
    said: AtomicU64,
}

impl Refusals {
    fn one(&self) {
        self.total.fetch_add(1, Ordering::Relaxed);
        self.unsaid.fetch_add(1, Ordering::Relaxed);
    }

    fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }
}

/// The requests in flight on some listeners, and those refused.
#[derive(Default)]
pub struct Pool {
    now: AtomicUsize,
    refusals: Refusals,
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
                self.refusals.one();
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
        self.refusals.total()
    }
}

/// The places each client address holds on the management listener
/// ([`PER_ADDRESS`]), and the requests refused past them. An address is
/// kept while it holds one.
#[derive(Default)]
pub struct PerAddress {
    held: Mutex<HashMap<String, usize>>,
    refusals: Refusals,
    /// The log said the cap is off ([`Limits::client`]), and it was
    /// not on since.
    off_said: AtomicBool,
}

/// A place of a client address in [`PerAddress`], given back when
/// dropped.
pub struct AddrHeld<'a>(&'a PerAddress, String);

impl Drop for AddrHeld<'_> {
    fn drop(&mut self) {
        let mut m = self.0.map();
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

impl PerAddress {
    fn map(&self) -> MutexGuard<'_, HashMap<String, usize>> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A place of `addr`, if it holds fewer than `max`; none counts one
    /// refused.
    pub(crate) fn take(&self, addr: String, max: usize) -> Option<AddrHeld<'_>> {
        let mut m = self.map();
        let n = m.get(&addr).copied().unwrap_or(0);
        if n >= max {
            drop(m);
            self.refusals.one();
            return None;
        }
        m.insert(addr.clone(), n + 1);
        Some(AddrHeld(self, addr))
    }

    /// The places `addr` holds now.
    #[cfg(test)]
    pub(crate) fn held_by(&self, addr: &str) -> usize {
        self.map().get(addr).copied().unwrap_or(0)
    }

    /// The requests refused since the process started.
    pub fn refused(&self) -> u64 {
        self.refusals.total()
    }
}

/// The limits of both listeners.
pub struct Limits {
    /// The serving listeners', `max_requests`.
    pub serving: Pool,
    /// The management listener's, [`MANAGEMENT`].
    pub management: Pool,
    /// The management listener's for each client address,
    /// [`PER_ADDRESS`].
    pub per_address: PerAddress,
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
            per_address: PerAddress::default(),
            max: AtomicUsize::new(max_requests(db)),
            read: AtomicU64::new(0),
            epoch: Instant::now(),
        }
    }

    fn ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// The serving listeners' limit (0: none): `max_requests`, read
    /// again from `db` when it was read `REREAD` ago or more, by one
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

    /// Says in the log, once a minute at most, how many requests `r`
    /// (of the `listeners`, refused `past` their limit) has since it
    /// last did.
    fn tell(&self, r: &Refusals, listeners: &str, past: fmt::Arguments<'_>) {
        let now = self.ms() + 1;
        let last = r.said.load(Ordering::Acquire);
        let every = u64::try_from(SAID_EVERY.as_millis()).unwrap_or(u64::MAX);
        if last != 0 && now.saturating_sub(last) < every {
            return;
        }
        if r.said
            .compare_exchange(last, now, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let n = r.unsaid.swap(0, Ordering::AcqRel);
        tracing::warn!("{listeners}: {n} requests answered 503 since the last such line, {past}");
    }

    /// The client address whose places on the management listener `req`
    /// takes ([`PER_ADDRESS`]): the one failed logins are counted by
    /// ([`lockout::client_addr`]). None, the cap off, without `trusted`
    /// proxies, as behind a proxy every request would then be its one
    /// address (said in the log once, at the first request with
    /// `X-Forwarded-For`, until they are set); or without a peer (a
    /// test's request).
    fn client(&self, trusted: &Nets, req: &Request) -> Option<String> {
        let off_said = &self.per_address.off_said;
        let peer = lockout::peer_of(req.extensions());
        if trusted.is_empty() {
            if req.headers().contains_key("x-forwarded-for")
                && !off_said.swap(true, Ordering::AcqRel)
            {
                let from = peer.map_or("an address not known".into(), |p| {
                    p.to_canonical().to_string()
                });
                tracing::warn!(
                    "management listener: a request came with X-Forwarded-For from {from}, and \
                     trusted_proxies is unset: the limit of {PER_ADDRESS} requests at once per \
                     client address is off, as every request through a proxy would be the \
                     proxy's; list the proxy in trusted_proxies"
                );
            }
            return None;
        }
        if off_said.load(Ordering::Relaxed) {
            off_said.store(false, Ordering::Relaxed);
        }
        let a = lockout::client_addr(trusted, peer, req.headers());
        (!a.is_empty()).then_some(a)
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
    let limits = &app.limits;
    let max = limits.max_requests(&app.db);
    let Some(_held) = limits.serving.take(max) else {
        let past = format_args!("past {max} at once");
        limits.tell(
            &limits.serving.refusals,
            "serving listeners (max_requests)",
            past,
        );
        return refused(&req, false, BUSY);
    };
    next.run(marked(cut_idle(req), &limits.serving, max)).await
}

/// [`serving`] for the management listener, of its own pool, but for
/// the health paths, and of [`PER_ADDRESS`] places of each client
/// address within it; an API path is refused in the envelope.
pub async fn management(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    if health::MANAGEMENT_PATHS.contains(&req.uri().path()) {
        return next.run(req).await;
    }
    let api = req.uri().path().starts_with("/api/");
    let limits = &app.limits;
    // The address's place first: one refused takes none of the pool's.
    let _mine = match limits.client(&app.auth.trusted_proxies(), &req) {
        Some(addr) => match limits.per_address.take(addr, PER_ADDRESS) {
            Some(h) => Some(h),
            None => {
                let past = format_args!("past {PER_ADDRESS} at once from one client address");
                limits.tell(&limits.per_address.refusals, "management listener", past);
                return refused(&req, api, CROWDED);
            }
        },
        None => None,
    };
    let Some(_held) = limits.management.take(MANAGEMENT) else {
        let past = format_args!("past {MANAGEMENT} at once");
        limits.tell(&limits.management.refusals, "management listener", past);
        return refused(&req, api, BUSY);
    };
    next.run(marked(cut_idle(req), &limits.management, MANAGEMENT))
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

/// The answer to `req`, past a limit: 503 saying `words`, `Retry-After:
/// 1`, kept by no cache; in the envelope if `api`. Its body is not read:
/// over HTTP/1 the connection then closes.
fn refused(req: &Request, api: bool, words: &str) -> Response {
    let st = StatusCode::SERVICE_UNAVAILABLE;
    let mut r = if api {
        crate::envelope::shed(st, crate::envelope::code_of(st), words)
    } else {
        (st, format!("{words}\n")).into_response()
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

/// `req` with its body read whole, if it is no larger than `max` and
/// comes whole within [`ANONYMOUS_TIME`]: a body read before its caller
/// is known, which a client sending a byte now and then would otherwise
/// keep in its place in the limit as long as it likes. Else the answer
/// `told` makes of a status and its words: 413 (at once if its length
/// says so), 408 (over HTTP/1 saying the connection closes: what is
/// left of the body is not read off), or 400 for a body that failed as
/// it came (its client gone).
pub async fn small_body(
    req: Request,
    max: usize,
    told: impl FnOnce(StatusCode, &str) -> Response,
) -> Result<Request, Box<Response>> {
    use futures_util::StreamExt;
    let http1 = req.version() < Version::HTTP_2;
    let (parts, body) = req.into_parts();
    let large = || {
        let words = format!("the request's body is larger than {} KiB", max >> 10);
        (StatusCode::PAYLOAD_TOO_LARGE, words)
    };
    let got = if body.size_hint().lower() > max as u64 {
        Err(large())
    } else {
        let read = async {
            let mut got = Vec::new();
            let mut chunks = body.into_data_stream();
            while let Some(chunk) = chunks.next().await {
                let Ok(chunk) = chunk else {
                    let words = "the request's body could not be read".to_string();
                    return Err((StatusCode::BAD_REQUEST, words));
                };
                if got.len() + chunk.len() > max {
                    return Err(large());
                }
                got.extend_from_slice(&chunk);
            }
            Ok(got)
        };
        tokio::time::timeout(ANONYMOUS_TIME, read)
            .await
            .unwrap_or_else(|_| Err((StatusCode::REQUEST_TIMEOUT, SLOW.to_string())))
    };
    match got {
        Ok(b) => Ok(Request::from_parts(parts, Body::from(b))),
        Err((st, words)) => {
            let mut r = told(st, &words);
            *r.status_mut() = st;
            if st == StatusCode::REQUEST_TIMEOUT && http1 {
                r.headers_mut()
                    .insert(header::CONNECTION, HeaderValue::from_static("close"));
            }
            Err(Box::new(r))
        }
    }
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

    /// A GET of `path` from the peer `peer`, saying `X-Forwarded-For:
    /// xff` if there is one.
    fn from(path: &str, peer: &str, xff: Option<&str>) -> Request {
        let mut r = req("GET", path, "");
        let peer: std::net::IpAddr = peer.parse().unwrap();
        let at = std::net::SocketAddr::from((peer, 50000));
        r.extensions_mut().insert(axum::extract::ConnectInfo(at));
        if let Some(x) = xff {
            r.headers_mut()
                .insert("x-forwarded-for", x.parse().unwrap());
        }
        r
    }

    /// Sets `trusted_proxies` as the API does.
    fn trust(app: &App, v: Option<&str>) {
        crate::auth::keys::set_setting(&app.db, "trusted_proxies", v).unwrap();
        app.auth.trusted_changed();
    }

    /// Waits until `addr` holds `n` places.
    async fn held_by(app: &App, addr: &str, n: usize) {
        let t = std::time::Instant::now();
        while app.limits.per_address.held_by(addr) != n {
            assert!(t.elapsed() < Duration::from_secs(10), "{addr}: not {n}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Within the management listener's 64, one client address holds 8
    /// at once: the client a trusted proxy says, or a peer not trusted
    /// (whatever it says), an IPv6 one by its /64. One more from it is
    /// refused at once, 503 with Retry-After, an API path's in the
    /// envelope (code unavailable), taking no place of the 64 and
    /// counted apart; other addresses, the proxy's own requests and the
    /// health paths go on. An address is forgotten once it holds none.
    #[tokio::test(flavor = "multi_thread")]
    async fn limit_per_address_caps_one_client_within_the_management_pool() {
        let (_d, app) = crate::serving::proxy::tests::app();
        trust(&app, Some("127.0.0.1"));
        let (release, released) = tokio::sync::watch::channel(false);
        let r = held(released).layer(axum::middleware::from_fn_with_state(
            app.clone(),
            management,
        ));
        let send = |path: &str, peer: &str, xff: Option<&str>| {
            tokio::spawn(r.clone().oneshot(from(path, peer, xff)))
        };
        let answer = |path: &str, peer: &str, xff: Option<&str>| {
            let a = r.clone().oneshot(from(path, peer, xff));
            async move { a.await.unwrap() }
        };
        let mut holding = Vec::new();
        for i in 0..PER_ADDRESS {
            let path = if i % 2 == 0 { "/hold" } else { "/api/v1/hold" };
            // The first hops are the client's to write.
            let xff = format!("198.51.100.{i}, 192.0.2.1");
            holding.push(send(path, "127.0.0.1", Some(&xff)));
        }
        held_by(&app, "192.0.2.1", PER_ADDRESS).await;
        in_flight(&app.limits.management, PER_ADDRESS).await;

        let a = answer("/api/v1/x", "127.0.0.1", Some("192.0.2.1")).await;
        assert_eq!(a.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(a.headers()[header::RETRY_AFTER], "1");
        assert_eq!(a.headers()[header::CACHE_CONTROL], "no-store");
        let body = axum::body::to_bytes(a.into_body(), 1 << 10).await.unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (&v["code"], &v["class"], &v["error"]),
            (&"unavailable".into(), &"transient".into(), &CROWDED.into())
        );
        let a = answer("/x", "127.0.0.1", Some("192.0.2.1")).await;
        assert_eq!(a.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(a.into_body(), 1 << 10).await.unwrap();
        assert_eq!(body, format!("{CROWDED}\n"));
        for p in ["/healthz", "/readyz"] {
            let a = answer(p, "127.0.0.1", Some("192.0.2.1")).await;
            assert_eq!(a.status(), StatusCode::OK, "{p}");
        }
        // Another client, the proxy itself, and a peer not trusted that
        // says it is the one held.
        for (peer, xff) in [
            ("127.0.0.1", Some("192.0.2.2")),
            ("127.0.0.1", None),
            ("203.0.113.5", Some("192.0.2.1")),
        ] {
            let a = answer("/api/v1/x", peer, xff).await;
            assert_eq!(a.status(), StatusCode::OK, "{peer} {xff:?}");
        }
        assert_eq!(app.limits.per_address.refused(), 2);
        assert_eq!(app.limits.management.refused(), 0);
        assert_eq!(app.limits.management.in_flight(), PER_ADDRESS);

        // An IPv6 client's addresses of one /64 are one client.
        for i in 0..PER_ADDRESS {
            let xff = format!("2001:db8:1:2::{i:x}");
            holding.push(send("/hold", "127.0.0.1", Some(&xff)));
        }
        held_by(&app, "2001:db8:1:2::/64", PER_ADDRESS).await;
        let a = answer("/x", "127.0.0.1", Some("2001:db8:1:2:ffff::1")).await;
        assert_eq!(a.status(), StatusCode::SERVICE_UNAVAILABLE);
        let a = answer("/x", "127.0.0.1", Some("2001:db8:1:3::1")).await;
        assert_eq!(a.status(), StatusCode::OK);
        assert_eq!(app.limits.per_address.refused(), 3);

        release.send_replace(true);
        for h in holding {
            assert_eq!(h.await.unwrap().unwrap().status(), StatusCode::OK);
        }
        assert!(app.limits.per_address.map().is_empty());
        assert_eq!(app.limits.management.in_flight(), 0);
        let a = answer("/api/v1/x", "127.0.0.1", Some("192.0.2.1")).await;
        assert_eq!(a.status(), StatusCode::OK);
    }

    /// Without `trusted_proxies` the cap is off: behind a proxy every
    /// request would be the proxy's. The log says so once, at the first
    /// request with X-Forwarded-For, and again once it was set and is
    /// unset again.
    #[tokio::test]
    async fn limit_per_address_is_off_without_trusted_proxies() {
        use tracing_subscriber::layer::SubscriberExt;
        let (_d, app) = crate::serving::proxy::tests::app();
        let w = crate::serving::proxy::tests::Warned::default();
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(w.clone()));
        // A callsite first used on another test's thread may be kept as
        // logged by none: its interest is made again with this one.
        tracing::callsite::rebuild_interest_cache();
        let (release, released) = tokio::sync::watch::channel(false);
        let r = held(released).layer(axum::middleware::from_fn_with_state(
            app.clone(),
            management,
        ));
        let off = |w: &crate::serving::proxy::tests::Warned| {
            let said = w.0.lock().unwrap();
            said.iter()
                .filter(|l| l.contains("trusted_proxies is unset"))
                .cloned()
                .collect::<Vec<_>>()
        };
        // None said before a request with X-Forwarded-For.
        let a = r.clone().oneshot(from("/x", "127.0.0.1", None)).await;
        assert_eq!(a.unwrap().status(), StatusCode::OK);
        assert!(off(&w).is_empty());
        let holding: Vec<_> = (0..PER_ADDRESS + 2)
            .map(|_| {
                let req = from("/hold", "127.0.0.1", Some("192.0.2.1"));
                tokio::spawn(r.clone().oneshot(req))
            })
            .collect();
        in_flight(&app.limits.management, PER_ADDRESS + 2).await;
        let a = r
            .clone()
            .oneshot(from("/x", "127.0.0.1", Some("192.0.2.1")));
        assert_eq!(a.await.unwrap().status(), StatusCode::OK);
        assert_eq!(app.limits.per_address.refused(), 0);
        assert!(app.limits.per_address.map().is_empty());
        let said = off(&w);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with(
                "management listener: a request came with X-Forwarded-For from 127.0.0.1, \
                 and trusted_proxies is unset: the limit of 8 requests at once per client \
                 address is off"
            ),
            "{said:?}"
        );
        release.send_replace(true);
        for h in holding {
            assert_eq!(h.await.unwrap().unwrap().status(), StatusCode::OK);
        }

        // Set, then unset again: said once more.
        trust(&app, Some("127.0.0.1"));
        let a = r
            .clone()
            .oneshot(from("/x", "127.0.0.1", Some("192.0.2.1")));
        assert_eq!(a.await.unwrap().status(), StatusCode::OK);
        trust(&app, None);
        for _ in 0..3 {
            let a = r
                .clone()
                .oneshot(from("/x", "127.0.0.1", Some("192.0.2.1")));
            assert_eq!(a.await.unwrap().status(), StatusCode::OK);
        }
        assert_eq!(off(&w).len(), 2, "{:?}", off(&w));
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
    /// back before its body is read off: more refused API uploads and
    /// changes without credentials (a JSON body, refused before it is
    /// read) that send their bodies slowly than its limit leave every
    /// place free, and the console's refusal of an upload, a 200 part, is
    /// read off alike.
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
            if path == "/api/v1/repos" {
                req = req.header(header::CONTENT_TYPE, "application/json");
            }
            tokio::spawn(r.clone().oneshot(req.body(body).unwrap()))
        };
        let mut sent = Vec::new();
        for i in 0..MANAGEMENT + 6 {
            let (path, session, want) = if i == MANAGEMENT {
                ("/c/r/f/upload", true, StatusCode::OK)
            } else if i % 2 == 1 {
                ("/api/v1/repos", false, StatusCode::UNAUTHORIZED)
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

    const FORM: &str = "application/x-www-form-urlencoded";
    const JSON: &str = "application/json";

    /// A POST of `body` to `path` on the management listener `r`, of
    /// content type `ty`, with `cookie` if there is one.
    async fn post_to(
        r: &Router,
        path: &str,
        ty: &str,
        cookie: Option<&str>,
        body: Body,
    ) -> Response {
        let mut req = axum::http::Request::builder()
            .method("POST")
            .uri(path)
            .header(header::CONTENT_TYPE, ty);
        if let Some(c) = cookie {
            req = req.header(header::COOKIE, c);
        }
        r.clone().oneshot(req.body(body).unwrap()).await.unwrap()
    }

    /// An answer's status and body, as text.
    async fn told(a: Response) -> (StatusCode, String) {
        let st = a.status();
        let b = axum::body::to_bytes(a.into_body(), 1 << 20).await.unwrap();
        (st, String::from_utf8_lossy(&b).into_owned())
    }

    /// A body read before its caller is known (a login form, an OIDC
    /// token's exchange) that its client dribbles, a byte every five
    /// seconds, never idle for a minute, holds its place for ten seconds
    /// at most: then it is answered 408, saying the connection closes,
    /// the login form's on its page and the exchange's in the envelope,
    /// and its place is free again.
    #[tokio::test(start_paused = true)]
    async fn limit_slow_anonymous_bodies_are_cut_after_ten_seconds() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let r = crate::web::router(app.clone());
        let dribbled = |path: &'static str, ty: &'static str| {
            let s = futures_util::stream::unfold((), |_| async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Some((Ok::<_, std::io::Error>("a"), ()))
            });
            let r = r.clone();
            let a = tokio::spawn(
                async move { post_to(&r, path, ty, None, Body::from_stream(s)).await },
            );
            (path, a)
        };
        let t = tokio::time::Instant::now();
        let sent: Vec<_> = (0..MANAGEMENT)
            .map(|i| match i % 2 {
                0 => dribbled("/login", FORM),
                _ => dribbled("/api/v1/oidc/token", JSON),
            })
            .collect();
        // Until then, each holds its place.
        in_flight(&app.limits.management, MANAGEMENT).await;
        let (st, _) = answer(&r, "GET", "/api/v1/repos").await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        for (path, a) in sent {
            let a = a.await.unwrap();
            assert_eq!(a.headers()[header::CONNECTION], "close", "{path}");
            let (st, text) = told(a).await;
            assert_eq!(st, StatusCode::REQUEST_TIMEOUT, "{path}");
            if path == "/login" {
                let said = "The login form was not sent within 10 seconds; try again.";
                assert!(text.contains(said), "{text}");
            } else {
                let v: Value = serde_json::from_str(&text).unwrap();
                assert_eq!(v["code"], "timeout", "{v}");
                assert_eq!(v["error"], SLOW, "{v}");
            }
        }
        let took = t.elapsed();
        assert!(took >= ANONYMOUS_TIME && took < IDLE, "{took:?}");
        assert_eq!(app.limits.management.in_flight(), 0);
        assert_eq!(answer(&r, "GET", "/api/v1/repos").await.0, StatusCode::OK);
    }

    /// A body read before its caller is known that is larger than its
    /// most is refused 413, at once by its length or as it comes; one
    /// within it is read as before: a login logs in, an exchange goes on
    /// to its token, and a field it does not know is still refused in
    /// the envelope.
    #[tokio::test(flavor = "multi_thread")]
    async fn limit_slow_small_bodies_past_their_most_are_refused() {
        let (_d, app) = crate::serving::proxy::tests::app();
        app.auth.create_user("dev", "dev-password", false).unwrap();
        let r = crate::web::router(app.clone());
        let large = Body::from(vec![b'a'; LOGIN_BODY + 1]);
        let (st, text) = told(post_to(&r, "/login", FORM, None, large).await).await;
        assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(text.contains("The login form is too large."), "{text}");
        let chunks = (0..9).map(|_| Ok::<_, std::io::Error>(vec![b' '; 8 << 10]));
        let large = Body::from_stream(futures_util::stream::iter(chunks));
        let a = post_to(&r, "/api/v1/oidc/token", JSON, None, large).await;
        let (st, text) = told(a).await;
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(v["code"], "too_large", "{v}");
        assert_eq!(
            v["error"], "the request's body is larger than 64 KiB",
            "{v}"
        );

        let form = Body::from("user=dev&password=dev-password&csrf=abc");
        let a = post_to(&r, "/login", FORM, Some("pkgpod_login=abc"), form).await;
        assert_eq!(a.status(), StatusCode::SEE_OTHER);
        let cookies: Vec<_> = a.headers().get_all(header::SET_COOKIE).iter().collect();
        assert!(
            cookies
                .iter()
                .any(|c| c.as_bytes().starts_with(b"pkgpod_session=")),
            "{cookies:?}"
        );
        let body = Body::from(r#"{"token": "not-a-jwt", "rule": "ci"}"#);
        let (st, text) = told(post_to(&r, "/api/v1/oidc/token", JSON, None, body).await).await;
        assert!(
            st.is_client_error() && st != StatusCode::REQUEST_TIMEOUT,
            "{st} {text}"
        );
        assert_ne!(st, StatusCode::PAYLOAD_TOO_LARGE, "{text}");
        let body = Body::from(r#"{"token": "not-a-jwt", "bogus": 1}"#);
        let (st, text) = told(post_to(&r, "/api/v1/oidc/token", JSON, None, body).await).await;
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            (st, &v["code"]),
            (StatusCode::UNPROCESSABLE_ENTITY, &"unknown_field".into())
        );
    }
}
