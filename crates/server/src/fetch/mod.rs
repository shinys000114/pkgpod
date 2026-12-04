// SPDX-License-Identifier: AGPL-3.0-only

//! The fetch coordinator: what proxies ask their upstreams
//! ([`pkgpod_proto::fetch`]: what they want and are answered).
//!
//! One fetch, a flight, runs for each [`Key`] at a time: a task of the
//! coordinator's own, no request's. Requests only follow it, and one
//! leaving does not end it; a file's fetch that no request follows any
//! more goes on, a few for each proxy at most (and a document's that
//! may be as large as a file, a maven SNAPSHOT's file: [`uncapped`]).
//! A flight takes a seq as it starts, before it asks, from a clock that
//! only goes forward, and keeps what it fetched in one guarded commit
//! ([`Backend::commit`]): the answer sent later wins whichever lands
//! first, and one of an upstream the proxy left (an older generation of
//! it) is kept nowhere and followed by no request of the new one.
//!
//! A file is written to a spool as it arrives, which every request that
//! wants it follows (the one that started it too), the bytes that would
//! end it (any, where a digest is expected) held back until it is known
//! whole, of the length and the digest the upstream said: a follower of
//! the whole file whose fetch fails gets an error before its last byte,
//! never a clean end. A request that sends the file on as it reads it
//! (an OCI blob's) has its end then, as it is stored ([`Ends::Checked`]:
//! a slow disk or commit leaves its client no idle wait); one that
//! serves it from the store after, once it is kept. A range ends once
//! its bytes are in: one that ends before what is held back ends before
//! the file is checked whole. A document is answered once it is kept.
//! Where something kept is asked for again,
//! a request waits a few seconds for the upstream, then is answered with
//! what is kept, while the flight goes on and keeps what comes; the
//! proxy's upstream is then not asked for a minute. Where what is kept
//! is served because the upstream failed, the proxy's log says why,
//! once a while for each kind of failure.
//!
//! A file whose digest is expected comes from the proxy's fallbacks
//! where the upstream fails (not reached, not in time, cut off, a 5xx,
//! a 429, not of its digest; never where it has nothing there), in
//! turn: a source that failed so is asked after the others for five
//! minutes, for each proxy, generation of its upstream and source. That
//! a source began to rest, and that one that rested answered again,
//! is told to the webhooks ([`Coordinator::source_changes`]).
//!
//! It stops the flights as the server stops: none starts after, and
//! those running are aborted, so that what they fetched is not kept
//! half done.

mod backend;
mod flight;
mod follow;
#[cfg(test)]
mod table;

pub(crate) use backend::{live_row, upstream_now, words};
pub use pkgpod_proto::fetch::Broken;

use std::collections::{HashMap, VecDeque, hash_map};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use axum::body::Bytes;
use pkgpod_base::Digest;
use pkgpod_base::store::Store;
use pkgpod_engine::cache::{CacheKind, CacheRow};
use pkgpod_proto::Failed;
use pkgpod_proto::fetch::{self, Answer, Fault, Follower, Key, Upstream, Verb, Want};
use pkgpod_proto::rules::{Failure, MAX_LOCATE, MAX_META};
use tokio::sync::Semaphore;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;

use flight::{End, Flight, Landing, Progress, Side};

/// How long a request waits for the upstream when what it asks for
/// again is kept: then what is kept is served (shorter than clients'
/// own timeouts, pip's 15 s).
const STALE_WAIT: Duration = Duration::from_secs(5);
/// For how long, once the upstream did not answer a request in time,
/// what the proxy keeps is served without asking it.
const QUIET: Duration = Duration::from_secs(60);
/// How long a flight waits for the upstream's headers, the wait for a
/// connection to it counted.
const HEADERS: Duration = Duration::from_secs(60);
/// How long a document's flight takes at most, its body read and kept
/// included: past it, nothing more is read. Not one that may be as
/// large as a file ([`uncapped`]).
const WHOLE: Duration = Duration::from_secs(60);
/// How long a file's flight waits for the next of its bytes (a large
/// file may take hours: its size limit bounds it), and a document's
/// that may be as large ([`uncapped`]).
const IDLE: Duration = Duration::from_secs(60);
/// Connections to one upstream origin at a time.
const PER_ORIGIN: usize = 32;
/// Flights of no cap on the whole ([`uncapped`]) no request follows
/// that go on, of one proxy and in all (another left so is aborted).
const DETACHED_PER_REPO: usize = 8;
const DETACHED_ALL: usize = 64;
/// The most a side fetch reads, whatever it is asked for: it holds
/// what it reads in memory (a fallback's document that says where a
/// file is, [`MAX_LOCATE`] at most; a `.sha1`, far less).
const SIDE_MAX: u64 = MAX_LOCATE;
/// How long a source a file failed to come from (the upstream or a
/// fallback, [`flight::falls_back`]) is asked after the others.
const REST: Duration = Duration::from_secs(300);
/// The most [`SourceChange`]s kept for the webhooks to read: past it,
/// the oldest go.
const MAX_CHANGES: usize = 1000;

/// A source of a proxy that began to rest (a file failed to come from
/// it), or that answered again after: what a webhook's `upstream`
/// event tells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceChange {
    /// The proxy's id.
    pub repo: i64,
    /// The generation of its upstream.
    pub generation: i64,
    /// The fallback's address, as set; none: the upstream.
    pub fallback: Option<String>,
    /// The origin it was asked at, where the fetch knows it (not of an
    /// upstream asked its own way, a registry's).
    pub origin: Option<String>,
    /// It began to fail; else it answered again.
    pub failing: bool,
}

/// Where the follower of a file a request is answered with ends
/// ([`Coordinator::lookup_as`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ends {
    /// Once the file is stored: kept, or not for a newer row or another
    /// upstream (its bytes in the store all the same). For a request
    /// that serves it from the store after.
    Stored,
    /// Once it is all written and right (of the length and the digest
    /// the upstream said), while it is stored, whatever the store does
    /// after: for a request that sends it on as it reads it, whose
    /// client is not left waiting on the disk and the database for its
    /// last bytes. Where a digest is expected, those are held back
    /// until then; a file of the length said but no digest holds back
    /// its last chunk until then, else nothing.
    Checked,
}

/// What a guarded commit did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// Written.
    Kept,
    /// Not written: the path has a row of a later seq (an answer sent
    /// after this one) or, for a miss, a pinned file or document; for a
    /// renewal, not the row validated.
    Newer,
    /// Not written: the proxy's upstream generation is another (its
    /// upstream changed), or there is no such proxy.
    Changed,
}

/// The server's side of the coordinator: where it keeps rows and files
/// and how it reaches upstreams (the engine, a repository's store and
/// the egress rules; a test's fakes). Every call but [`Backend::name`]
/// may block: the coordinator makes them on the blocking pool.
pub trait Backend: Send + Sync + 'static {
    /// The largest seq of any row kept: the coordinator's seqs are
    /// larger, whatever the clock says.
    fn last_seq(&self) -> Result<i64, Failed>;
    /// Proxy `repo`'s upstream generation now; `None` where there is no
    /// such proxy.
    fn generation(&self, repo: i64) -> Result<Option<i64>, Failed>;
    /// What proxy `repo` keeps at `path` (a row kept for an older
    /// generation of its upstream is none).
    fn row(&self, repo: i64, path: &str) -> Result<Option<CacheRow>, Failed>;
    /// Where proxy `repo`'s files are written as they arrive, and kept.
    fn store(&self, repo: i64) -> Result<Store, Failed>;
    /// Keeps `rows`, the one asked for first, then those kept with it
    /// ([`fetch::Derived`]), in one transaction, as fetched by the
    /// flight of `seq` for `generation` of proxy `repo`'s upstream:
    /// [`Kept::Changed`] (nothing written) where the proxy's generation
    /// is another; [`Kept::Newer`] (nothing written) where the first
    /// row's path has a row of a seq not below `seq`; else each written
    /// with `seq` and `generation`, a pin kept, but one kept with it
    /// whose path has a row already (named by its digest, its bytes are
    /// never replaced).
    fn commit(
        &self,
        repo: i64,
        generation: i64,
        seq: i64,
        rows: &[CacheRow],
    ) -> Result<Kept, Failed>;
    /// The upstream said what proxy `repo` keeps at `path` has not
    /// changed: fresh again from `fetched`, with `seq`, if it is still
    /// the row validated (of `generation`, of a lower seq, its sha256
    /// `validated`). [`Kept::Newer`] where it is not.
    fn renew(
        &self,
        repo: i64,
        generation: i64,
        seq: i64,
        path: &str,
        validated: Option<&Digest>,
        fetched: i64,
    ) -> Result<Kept, Failed>;
    /// What a [`fetch::From::Url`] of proxy `repo` at `generation` is
    /// asked through: the egress rules of the proxy as it is (which
    /// addresses it may reach). One is made for each generation and
    /// dropped once the proxy's upstream changes.
    fn upstream(&self, repo: i64, generation: i64) -> Result<Arc<dyn Upstream>, Fault>;
    /// Proxy `repo`'s name, for the log, from what is held in memory
    /// (it may not block).
    fn name(&self, repo: i64) -> String {
        format!("proxy {repo}")
    }
}

/// The time, as the coordinator reads it: rows' times and its seqs.
pub trait Clock: Send + Sync + 'static {
    /// Microseconds since the Unix epoch.
    fn micros(&self) -> i64;
}

/// The system's clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn micros(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_micros() as i64)
    }
}

/// The backend of a coordinator of no server (a test's): it knows no
/// proxy, so it asks nowhere and keeps nothing.
#[cfg(test)]
struct Unwired;

#[cfg(test)]
impl Backend for Unwired {
    fn last_seq(&self) -> Result<i64, Failed> {
        Ok(0)
    }
    fn generation(&self, _: i64) -> Result<Option<i64>, Failed> {
        Ok(None)
    }
    fn row(&self, _: i64, _: &str) -> Result<Option<CacheRow>, Failed> {
        Ok(None)
    }
    fn store(&self, _: i64) -> Result<Store, Failed> {
        Err(Failed { full: false })
    }
    fn commit(&self, _: i64, _: i64, _: i64, _: &[CacheRow]) -> Result<Kept, Failed> {
        Ok(Kept::Changed)
    }
    fn renew(
        &self,
        _: i64,
        _: i64,
        _: i64,
        _: &str,
        _: Option<&Digest>,
        _: i64,
    ) -> Result<Kept, Failed> {
        Ok(Kept::Changed)
    }
    fn upstream(&self, _: i64, _: i64) -> Result<Arc<dyn Upstream>, Fault> {
        Err(changed())
    }
}

/// The server's one fetch coordinator ([`crate::App::fetch`]).
pub struct Coordinator {
    tasks: Mutex<JoinSet<()>>,
    inner: Arc<Inner>,
}

/// What the coordinator's flights share with it.
struct Inner {
    backend: Arc<dyn Backend>,
    clock: Arc<dyn Clock>,
    /// The last seq taken.
    seq: AtomicI64,
    /// The server is stopping: no flight starts.
    stopping: AtomicBool,
    shared: Mutex<Shared>,
}

/// The coordinator's state, under one lock held for moments only.
#[derive(Default)]
struct Shared {
    flights: HashMap<Key, Entry>,
    sides: HashMap<Key, Arc<Side>>,
    /// How many flights left the map: a request that read what is kept
    /// before one did reads it again (it may have kept it meanwhile).
    ended: u64,
    /// Flights of no cap on the whole no request follows, by proxy, and
    /// in all.
    detached: HashMap<i64, usize>,
    detached_all: usize,
    /// By proxy, the generation below which nothing starts (its
    /// upstream changed).
    live: HashMap<i64, i64>,
    /// Until when proxies (at a generation) are not asked for what they
    /// keep.
    quiet: HashMap<(i64, i64), Instant>,
    /// Until when sources (by proxy, generation and fallback; the
    /// upstream none) are asked for files after the others.
    rest: HashMap<(i64, i64, Option<String>), Instant>,
    /// Sources (keyed as [`Shared::rest`]) that began to rest and did
    /// not answer since, whatever their rest: the origin they failed
    /// at, where known. Their answer is told as their recovery.
    failing: HashMap<(i64, i64, Option<String>), Option<String>>,
    /// What sources did, for the webhooks, oldest first.
    changes: VecDeque<SourceChange>,
    /// What proxies' URLs are asked through, by proxy and generation.
    clients: HashMap<(i64, i64), Arc<dyn Upstream>>,
    /// Connections by upstream origin: those someone asks or waits to
    /// ask ([`flight::Origin`]).
    origins: HashMap<String, Arc<Semaphore>>,
}

/// A flight in the map, and who follows it.
struct Entry {
    flight: Arc<Flight>,
    subs: usize,
    /// Counted in [`Shared::detached`].
    detached: bool,
}

impl Shared {
    /// Keeps `c` for the webhooks, the oldest dropped past
    /// [`MAX_CHANGES`].
    fn tell(&mut self, c: SourceChange) {
        if self.changes.len() >= MAX_CHANGES {
            self.changes.pop_front();
        }
        self.changes.push_back(c);
    }

    /// Takes flight `f` out of the map, if it is there.
    fn remove(&mut self, f: &Arc<Flight>) {
        if !self
            .flights
            .get(&f.key)
            .is_some_and(|e| Arc::ptr_eq(&e.flight, f))
        {
            return;
        }
        if let Some(e) = self.flights.remove(&f.key)
            && e.detached
        {
            self.undetach(f.key.repo);
        }
        self.ended += 1;
    }

    fn undetach(&mut self, repo: i64) {
        if let Some(n) = self.detached.get_mut(&repo) {
            *n -= 1;
            if *n == 0 {
                self.detached.remove(&repo);
            }
        }
        self.detached_all -= 1;
    }

    /// Whether proxy `repo` at `generation` is not asked for what it
    /// keeps now.
    fn is_quiet(&mut self, repo: i64, generation: i64) -> bool {
        let now = Instant::now();
        self.quiet.retain(|_, until| now < *until);
        self.quiet.contains_key(&(repo, generation))
    }

    /// The generation below which nothing of proxy `repo` starts, the
    /// one just read (`read`) or one its upstream was changed to since.
    fn live(&self, repo: i64, read: i64) -> i64 {
        self.live.get(&repo).map_or(read, |l| (*l).max(read))
    }
}

/// Of a lookup that read what is kept: start a flight whatever ended
/// since.
const ANYWAY: u64 = u64::MAX;

/// What a lookup does next ([`Coordinator::step`]).
enum Step {
    Answer(Box<Answer>),
    Join(Arc<Flight>),
    Start(Arc<Flight>),
    /// Read what is kept again; how many flights had ended before.
    Read(u64),
}

/// A request's following of a flight: while any is held, it is
/// followed; once the last goes, one of no cap on the whole
/// ([`uncapped`]) goes on detached, or is aborted where too many do.
struct Sub {
    inner: Arc<Inner>,
    flight: Arc<Flight>,
}

impl Drop for Sub {
    fn drop(&mut self) {
        self.inner.leave(&self.flight);
    }
}

/// The failure of a fetch for an upstream the proxy no longer has.
fn changed() -> Fault {
    Fault::Upstream(Failure::Nowhere, "the upstream changed; ask again".into())
}

/// The failure of a fetch the server stopped.
fn stopping() -> Fault {
    Fault::Upstream(Failure::Unanswered, "the server is stopping".into())
}

/// Whether the flight for `want` is waited for a part at a time,
/// [`IDLE`] for each, with no cap on the whole, and goes on once no
/// request follows it (a few at most): a file's GET, and a document's
/// that may be as large as a file, larger than [`MAX_META`] (a maven
/// SNAPSHOT's file, asked for again as a document is), which a slow
/// upstream may well take more than [`WHOLE`] to send.
pub(crate) fn uncapped(want: &Want) -> bool {
    want.key.verb == Verb::Get && (want.kind == CacheKind::File || want.limit > MAX_META)
}

/// Whether what is kept, `row`, is asked for again once old: a
/// document, and a file that is replaced under its name (a file
/// server's).
fn renews(want: &Want, row: &CacheRow) -> bool {
    row.kind == CacheKind::Meta || (want.renewable && row.kind == CacheKind::File)
}

/// The answer from what is kept, where it needs no upstream: a file
/// (one not renewed, or fresh), a fresh document, a fresh miss.
fn fresh(want: &Want, have: Option<&CacheRow>, now: i64) -> Option<Answer> {
    let row = have?;
    let fresh = now - row.fetched < want.ttl;
    match row.kind {
        CacheKind::File if fresh || !renews(want, row) => Some(Answer::Fresh(row.clone())),
        CacheKind::Meta if fresh => Some(Answer::Fresh(row.clone())),
        CacheKind::Miss if fresh => Some(Answer::Missing),
        _ => None,
    }
}

/// What may answer a flight's follower: the outcome, or, for a file's
/// GET, what the upstream said of it.
fn ready(file: bool, p: &Progress) -> bool {
    p.end.is_some() || (file && p.decided.is_some())
}

impl Coordinator {
    /// A coordinator of no server, which knows no proxy, so asks
    /// nowhere.
    #[cfg(test)]
    fn new() -> Coordinator {
        Coordinator::build(Arc::new(Unwired), Arc::new(SystemClock), 0)
    }

    /// A coordinator that keeps and asks through `backend`, its time
    /// read from `clock`; its seqs follow those `backend` keeps.
    pub fn with(backend: Arc<dyn Backend>, clock: Arc<dyn Clock>) -> Result<Coordinator, Failed> {
        let last = backend.last_seq()?;
        Ok(Coordinator::build(backend, clock, last))
    }

    fn build(backend: Arc<dyn Backend>, clock: Arc<dyn Clock>, last: i64) -> Coordinator {
        let seq = AtomicI64::new(last.max(clock.micros()));
        Coordinator {
            tasks: Mutex::new(JoinSet::new()),
            inner: Arc::new(Inner {
                backend,
                clock,
                seq,
                stopping: AtomicBool::new(false),
                shared: Mutex::new(Shared::default()),
            }),
        }
    }

    fn tasks(&self) -> MutexGuard<'_, JoinSet<()>> {
        self.tasks.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs `task` as one of the coordinator's own, on the runtime it
    /// is called in: a request that started it and leaves does not end
    /// it; only it, its abort, or the server stopping does. `None`, and
    /// not run, once the server is stopping.
    fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) -> Option<AbortHandle> {
        let mut t = self.tasks();
        if self.inner.stopping.load(Ordering::SeqCst) {
            // Dropped once nothing is held: what it holds lets go of
            // the coordinator's state as it goes.
            drop(t);
            drop(task);
            return None;
        }
        while let Some(r) = t.try_join_next() {
            if let Err(e) = r
                && e.is_panic()
            {
                tracing::error!("a fetch panicked: {e}");
            }
        }
        Some(t.spawn(task))
    }

    /// Stops as the server stops: no flight starts any more, and those
    /// running are aborted, what they hold dropped (a file being
    /// fetched is removed, nothing is kept, its followers get an
    /// error); returns once they ended. Again, nothing more to do.
    pub async fn shutdown(&self) {
        let mut set = {
            let mut t = self.tasks();
            self.inner.stopping.store(true, Ordering::SeqCst);
            std::mem::take(&mut *t)
        };
        set.shutdown().await;
    }

    /// The answer to `want`: from what is kept where it is fresh, else
    /// from the flight for its key, joined or started.
    ///
    /// Where what is kept is to be asked for again, the upstream is
    /// waited for a few seconds at most (a document's whole answer, a
    /// file's headers), then what is kept is answered, the flight going
    /// on; and at once while the proxy is quiet or the flight is known
    /// slow. Else a document is answered once kept (or why not), a file
    /// once the upstream said what it sends, as it arrives, its end once
    /// it is stored ([`Ends::Stored`]).
    pub async fn lookup(&self, want: Want) -> Answer {
        self.lookup_as(want, Ends::Stored).await
    }

    /// The answer to `want`, as [`Coordinator::lookup`] gives it, a
    /// file's follower ending as `ends` says.
    pub async fn lookup_as(&self, want: Want, ends: Ends) -> Answer {
        let inner = &self.inner;
        let key = want.key.clone();
        let mut have = want.have.clone();
        // What was read of the backend, and how many flights had ended
        // before.
        let mut read: Option<(u64, Option<i64>)> = None;
        let mut reads = 0;
        let (sub, stale) = loop {
            if let Some(a) = fresh(&want, have.as_ref(), inner.now()) {
                return a;
            }
            let stale = have.clone().filter(|row| renews(&want, row));
            let step = {
                let mut g = inner.shared();
                let s = &mut *g;
                self.step(s, &want, &have, stale.as_ref(), read)
            };
            let ended = match step {
                Step::Answer(a) => return *a,
                Step::Join(flight) => {
                    let sub = Sub {
                        inner: inner.clone(),
                        flight,
                    };
                    break (sub, stale);
                }
                Step::Start(flight) => {
                    let sub = Sub {
                        inner: inner.clone(),
                        flight: flight.clone(),
                    };
                    let ask = flight::Ask::of(&want, have.clone());
                    let landing = Landing::new(inner.clone(), flight.clone());
                    let task = flight::run(inner.clone(), flight.clone(), ask, landing);
                    // Not run once the server stops: its landing ends it.
                    if let Some(h) = self.spawn(task) {
                        flight.set_abort(h);
                    }
                    break (sub, stale);
                }
                Step::Read(ended) => ended,
            };
            let (repo, path) = (key.repo, key.path.clone());
            match inner
                .blocking(move |b| {
                    let g = b.generation(repo).map_err(Fault::Here)?;
                    Ok((g, b.row(repo, &path).map_err(Fault::Here)?))
                })
                .await
            {
                Ok((generation, row)) => {
                    have = row;
                    // Flights keep ending as it reads: it starts one
                    // anyway (`ANYWAY`).
                    reads += 1;
                    let ended = if reads > 3 { ANYWAY } else { ended };
                    read = Some((ended, generation));
                }
                Err(f) => return Answer::Failed(f),
            }
        };
        let mut rx = sub.flight.subscribe();
        let file = sub.flight.file;
        let wait = async {
            let p = rx.wait_for(|p| ready(file, p)).await;
            p.map(|p| p.clone())
        };
        let waited = match &stale {
            Some(_) => tokio::time::timeout(STALE_WAIT, wait).await,
            None => Ok(wait.await),
        };
        let p = match waited {
            Ok(Ok(p)) => p,
            Ok(Err(_)) => return Answer::Failed(stopping()),
            Err(_) => {
                // Slow: what is kept is served, and the flight goes on.
                sub.flight.set_late();
                inner.set_quiet(key.repo, key.generation);
                return Answer::Stale(stale.expect("a stale wait"));
            }
        };
        inner.answer(sub, stale, p, ends).await
    }

    /// What a lookup of `want` does next, as the map is: answer, join
    /// the flight running, start one (put in the map, followed by the
    /// caller, to run once the map is let go), or read what is kept
    /// again, as it does before it starts one (`read`: how many flights
    /// had ended before, and the proxy's generation then; a flight that
    /// ended since may have kept it).
    fn step(
        &self,
        s: &mut Shared,
        want: &Want,
        have: &Option<CacheRow>,
        stale: Option<&CacheRow>,
        read: Option<(u64, Option<i64>)>,
    ) -> Step {
        let key = &want.key;
        if let Some(row) = stale
            && s.is_quiet(key.repo, key.generation)
        {
            return Step::Answer(Box::new(Answer::Stale(row.clone())));
        }
        if let Some(e) = s.flights.get_mut(key) {
            if let Some(row) = stale
                && e.flight.late()
            {
                return Step::Answer(Box::new(Answer::Stale(row.clone())));
            }
            e.subs += 1;
            let flight = e.flight.clone();
            if std::mem::take(&mut e.detached) {
                s.undetach(key.repo);
            }
            return Step::Join(flight);
        }
        let Some((ended, generation)) = read else {
            return Step::Read(s.ended);
        };
        if ended != s.ended && ended != ANYWAY {
            return Step::Read(s.ended);
        }
        let Some(generation) = generation else {
            return Step::Answer(Box::new(Answer::Failed(changed())));
        };
        if key.generation < s.live(key.repo, generation) {
            return Step::Answer(Box::new(match have {
                Some(row) if row.kind != CacheKind::Miss => Answer::Stale(row.clone()),
                _ => Answer::Failed(changed()),
            }));
        }
        let file = want.kind == CacheKind::File && key.verb == Verb::Get;
        let seq = self.inner.next_seq();
        let flight = Arc::new(Flight::new(key.clone(), seq, file, uncapped(want)));
        s.flights.insert(
            key.clone(),
            Entry {
                flight: flight.clone(),
                subs: 1,
                detached: false,
            },
        );
        Step::Start(flight)
    }

    /// The bytes the upstream answers a GET of `key` with (where it
    /// answers 2xx; `None` where it has nothing there, 404 or 410), asked
    /// in `accept`, at most `limit` of them and never more than
    /// [`SIDE_MAX`], as they are held in memory: asked once for all who
    /// ask meanwhile, kept nowhere (maven's `.sha1` beside a file, what
    /// says where a fallback's files are).
    pub async fn side(
        &self,
        key: Key,
        from: fetch::From,
        accept: Option<&'static str>,
        limit: u64,
    ) -> Result<Option<Bytes>, Fault> {
        let inner = &self.inner;
        let (side, start) = {
            let mut s = inner.shared();
            if s.live.get(&key.repo).is_some_and(|l| key.generation < *l) {
                return Err(changed());
            }
            match s.sides.get(&key) {
                Some(x) => (x.clone(), false),
                None => {
                    let x = Arc::new(Side::new(key.clone()));
                    s.sides.insert(key, x.clone());
                    (x, true)
                }
            }
        };
        let mut rx = side.subscribe();
        if start {
            let limit = limit.min(SIDE_MAX);
            let landing = flight::SideLanding::new(inner.clone(), side.clone());
            let task = flight::run_side(inner.clone(), side.clone(), from, accept, limit, landing);
            if let Some(h) = self.spawn(task) {
                side.set_abort(h);
            }
        }
        let answered = rx.wait_for(Option::is_some).await.map(|v| v.clone());
        match answered {
            Ok(v) => v.expect("an answer"),
            Err(_) => Err(stopping()),
        }
    }

    /// What proxy `repo`'s URLs at `generation` of its upstream are
    /// asked through, as its flights ask them (a fallback's too).
    pub(crate) async fn upstream(
        &self,
        repo: i64,
        generation: i64,
    ) -> Result<Arc<dyn Upstream>, Fault> {
        self.inner.client(repo, generation).await
    }

    /// Proxy `repo`'s upstream changed to generation `below`: its
    /// flights of older ones are aborted (their followers get an error,
    /// what they fetched is not kept), its quiet ends, what it asked
    /// through is dropped, and none of them starts again, whatever a
    /// request read before.
    pub fn abort_repo(&self, repo: i64, below: i64) {
        let stops = {
            let mut s = self.inner.shared();
            let l = s.live.entry(repo).or_insert(below);
            *l = (*l).max(below);
            stop_where(&mut s, |r, g| r == repo && g < below)
        };
        for h in stops {
            h.abort();
        }
    }

    /// What proxies' sources did since this was last asked, oldest
    /// first: those that began to rest, and those that rested and
    /// answered again (whether their rest was over or not).
    pub fn source_changes(&self) -> Vec<SourceChange> {
        self.inner.shared().changes.drain(..).collect()
    }

    /// Proxy `repo` is gone: as [`Coordinator::abort_repo`] for every
    /// generation of it, and nothing of it is remembered (its id may be
    /// another's later).
    pub fn forget_repo(&self, repo: i64) {
        let stops = {
            let mut s = self.inner.shared();
            s.live.remove(&repo);
            stop_where(&mut s, |r, _| r == repo)
        };
        for h in stops {
            h.abort();
        }
    }

    /// How many tasks run.
    #[cfg(test)]
    fn running(&self) -> usize {
        let mut t = self.tasks();
        while t.try_join_next().is_some() {}
        t.len()
    }

    /// What the coordinator holds now.
    #[cfg(test)]
    pub(crate) fn census(&self) -> Census {
        let mut s = self.inner.shared();
        let now = Instant::now();
        s.quiet.retain(|_, until| now < *until);
        assert_eq!(s.detached.values().sum::<usize>(), s.detached_all);
        s.rest.retain(|_, until| now < *until);
        Census {
            flights: s.flights.len(),
            sides: s.sides.len(),
            quiet: s.quiet.len(),
            rest: s.rest.len(),
            origins: s.origins.len(),
            detached: s.detached_all,
            clients: s.clients.len(),
        }
    }
}

/// What a coordinator holds.
#[cfg(test)]
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Census {
    pub(crate) flights: usize,
    pub(crate) sides: usize,
    pub(crate) quiet: usize,
    pub(crate) rest: usize,
    pub(crate) origins: usize,
    pub(crate) detached: usize,
    pub(crate) clients: usize,
}

/// Stops the flights of the proxies and generations `which` holds:
/// out of the map, failed for their followers; their quiet, what they
/// asked through dropped. Their tasks are to be aborted (once the lock
/// is let go).
fn stop_where(s: &mut Shared, which: impl Fn(i64, i64) -> bool) -> Vec<AbortHandle> {
    let mut stops = Vec::new();
    let doomed: Vec<Arc<Flight>> = s
        .flights
        .values()
        .filter(|e| which(e.flight.key.repo, e.flight.key.generation))
        .map(|e| e.flight.clone())
        .collect();
    for f in doomed {
        s.remove(&f);
        f.end(End::Failed(changed()));
        stops.extend(f.abort_handle());
    }
    let sides: Vec<Arc<Side>> = s
        .sides
        .values()
        .filter(|x| which(x.key.repo, x.key.generation))
        .cloned()
        .collect();
    for x in sides {
        s.sides.remove(&x.key);
        x.end(Err(changed()));
        stops.extend(x.abort_handle());
    }
    s.quiet.retain(|(r, g), _| !which(*r, *g));
    s.rest.retain(|(r, g, _), _| !which(*r, *g));
    s.failing.retain(|(r, g, _), _| !which(*r, *g));
    s.clients.retain(|(r, g), _| !which(*r, *g));
    stops
}

impl Inner {
    fn shared(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Now, in seconds.
    fn now(&self) -> i64 {
        self.clock.micros().div_euclid(1_000_000)
    }

    /// A new seq: after every one taken, and the clock's time if later.
    fn next_seq(&self) -> i64 {
        let now = self.clock.micros();
        let mut last = self.seq.load(Ordering::SeqCst);
        loop {
            let next = (last + 1).max(now);
            match self
                .seq
                .compare_exchange_weak(last, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return next,
                Err(l) => last = l,
            }
        }
    }

    /// `f` of the backend, on the blocking pool.
    async fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(&dyn Backend) -> Result<T, Fault> + Send + 'static,
    ) -> Result<T, Fault> {
        let b = self.backend.clone();
        match tokio::task::spawn_blocking(move || f(&*b)).await {
            Ok(r) => r,
            Err(e) => {
                tracing::error!("a fetch's call of the server failed: {e}");
                Err(Fault::Here(Failed { full: false }))
            }
        }
    }

    /// Proxy `repo` at `generation` is not asked for what it keeps for
    /// a while: its upstream did not answer in time.
    fn set_quiet(&self, repo: i64, generation: i64) {
        let until = Instant::now() + QUIET;
        if self
            .shared()
            .quiet
            .insert((repo, generation), until)
            .is_none()
        {
            tracing::warn!(
                "{}: the upstream did not answer in {} s; what is kept is served meanwhile",
                self.backend.name(repo),
                STALE_WAIT.as_secs()
            );
        }
    }

    /// The upstream a slow flight asked answered after all: asked again.
    fn end_quiet(&self, repo: i64, generation: i64) {
        self.shared().quiet.remove(&(repo, generation));
    }

    /// Which of sources `names` (the upstream: none) of `key`'s proxy
    /// and generation rest: a file failed to come from them lately.
    fn resting<'a>(&self, key: &Key, names: impl Iterator<Item = Option<&'a str>>) -> Vec<bool> {
        let mut s = self.shared();
        let now = Instant::now();
        s.rest.retain(|_, until| now < *until);
        names
            .map(|n| {
                let at = (key.repo, key.generation, n.map(String::from));
                s.rest.contains_key(&at)
            })
            .collect()
    }

    /// A file failed to come from source `name` of `key`'s proxy (the
    /// upstream: none), asked at `origin` where known, as `why` says:
    /// it is asked after the others for [`REST`], which the log says as
    /// it starts; the webhooks are told it fails, unless they were and
    /// it did not answer since.
    fn rest(&self, key: &Key, name: Option<&str>, origin: Option<String>, why: &Fault) {
        let at = (key.repo, key.generation, name.map(String::from));
        {
            let mut s = self.shared();
            if s.rest.insert(at.clone(), Instant::now() + REST).is_some() {
                return;
            }
            if let hash_map::Entry::Vacant(e) = s.failing.entry(at) {
                e.insert(origin.clone());
                s.tell(SourceChange {
                    repo: key.repo,
                    generation: key.generation,
                    fallback: name.map(String::from),
                    origin,
                    failing: true,
                });
            }
        }
        let source = match name {
            None => "its upstream".to_string(),
            Some(n) => format!("fallback {n}"),
        };
        let why = match why {
            Fault::Upstream(_, w) => w.clone(),
            Fault::Here(f) => f.to_string(),
        };
        tracing::warn!(
            "{}: a file could not come from {source}, which is asked after the others for {} minutes: {}",
            self.backend.name(key.repo),
            REST.as_secs() / 60,
            why.escape_debug()
        );
    }

    /// A file came from source `name` of `key`'s proxy: it rests no
    /// more, and if it had failed, the webhooks are told it answers.
    fn unrest(&self, key: &Key, name: Option<&str>) {
        let at = (key.repo, key.generation, name.map(String::from));
        let mut s = self.shared();
        s.rest.remove(&at);
        if let Some(origin) = s.failing.remove(&at) {
            s.tell(SourceChange {
                repo: key.repo,
                generation: key.generation,
                fallback: name.map(String::from),
                origin,
                failing: false,
            });
        }
    }

    /// What proxy `repo` at `generation` asks its URLs through.
    async fn client(&self, repo: i64, generation: i64) -> Result<Arc<dyn Upstream>, Fault> {
        if let Some(c) = self.shared().clients.get(&(repo, generation)) {
            return Ok(c.clone());
        }
        let c = self.blocking(move |b| b.upstream(repo, generation)).await?;
        let mut s = self.shared();
        if s.live.get(&repo).is_some_and(|l| generation < *l) {
            return Err(changed());
        }
        Ok(s.clients.entry((repo, generation)).or_insert(c).clone())
    }

    /// The connections to upstream `origin`, to ask it through.
    fn origin(self: &Arc<Self>, origin: &str) -> flight::Origin {
        let mut s = self.shared();
        let x = s
            .origins
            .entry(origin.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(PER_ORIGIN)))
            .clone();
        flight::Origin::new(self.clone(), origin.to_string(), x)
    }

    /// A follower of flight `f` went: the last of one of no cap on the
    /// whole ([`uncapped`]) leaves it detached, and aborted where too
    /// many are; but one whole and being stored, which ends on its own
    /// (its followers that sent it on had it whole).
    fn leave(&self, f: &Arc<Flight>) {
        let stop = {
            let mut g = self.shared();
            let s = &mut *g;
            let Some(e) = s
                .flights
                .get_mut(&f.key)
                .filter(|e| Arc::ptr_eq(&e.flight, f))
            else {
                return;
            };
            e.subs -= 1;
            // One whole and being stored ends on its own.
            if e.subs > 0 || !f.uncapped || f.ended() || f.checked() {
                return;
            }
            let repo = f.key.repo;
            let n = s.detached.get(&repo).copied().unwrap_or(0);
            if n < DETACHED_PER_REPO && s.detached_all < DETACHED_ALL {
                e.detached = true;
                *s.detached.entry(repo).or_default() += 1;
                s.detached_all += 1;
                return;
            }
            s.remove(f);
            f.end(End::Failed(Fault::Upstream(
                Failure::Unanswered,
                "no request follows it, and too many fetches go on so".into(),
            )));
            f.abort_handle()
        };
        if let Some(h) = stop {
            h.abort();
        }
    }

    /// The answer of flight `sub` follows, as it is now (`p`), what is
    /// kept being `stale` where it is to be served if the flight fails;
    /// a file's follower ending as `ends` says.
    async fn answer(&self, sub: Sub, stale: Option<CacheRow>, p: Progress, ends: Ends) -> Answer {
        let end = match p.end {
            Some(end) => end,
            None => {
                let Some(d) = p.decided else {
                    return Answer::Failed(stopping());
                };
                let Some(spool) = d.spool.clone() else {
                    return Answer::Failed(stopping());
                };
                let read = follow::Reader::new(sub, spool, p.attempt, ends);
                return Answer::Stream(Follower::new(
                    d.len,
                    d.content_type.clone(),
                    d.etag.clone(),
                    d.last_modified.clone(),
                    Box::new(read),
                ));
            }
        };
        match end {
            End::Kept(row) | End::Renewed(row) => Answer::Fresh(*row),
            End::Head => {
                let d = p.decided.expect("a HEAD's answer");
                Answer::Stream(Follower::new(
                    d.len,
                    d.content_type.clone(),
                    d.etag.clone(),
                    d.last_modified.clone(),
                    Box::new(follow::Nothing),
                ))
            }
            End::Missing => Answer::Missing,
            End::Moved(to) => Answer::Moved(to),
            End::Failed(f) => match stale {
                Some(row) => {
                    // Served all the same: the log says why, once a
                    // while for each kind.
                    if let Fault::Upstream(kind, why) = &f {
                        crate::serving::proxy::log_failed(
                            &self.backend.name(sub.flight.key.repo),
                            *kind,
                            &format!("{why}; what is kept is served"),
                        );
                    }
                    Answer::Stale(row)
                }
                None => Answer::Failed(f),
            },
            End::Changed => Answer::Failed(changed()),
            End::Newer => {
                // A row sent later is kept: that one is answered.
                let (repo, path) = (sub.flight.key.repo, sub.flight.key.path.clone());
                drop(sub);
                match self
                    .blocking(move |b| b.row(repo, &path).map_err(Fault::Here))
                    .await
                {
                    Ok(Some(row)) if row.kind == CacheKind::Miss => Answer::Missing,
                    Ok(Some(row)) => Answer::Fresh(row),
                    Ok(None) => Answer::Failed(changed()),
                    Err(f) => Answer::Failed(f),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;

    /// Sets its flag as it is dropped.
    struct Dropped(Arc<AtomicBool>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// Waits, up to a second, for `c` to run no task.
    async fn idle(c: &Coordinator) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while c.running() > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a task that ended is still running");
    }

    /// A task outlives what started it, and once it ends it is not held.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fetch_a_task_runs_on_its_own_and_ends() {
        let c = Coordinator::new();
        let (tx, rx) = tokio::sync::oneshot::channel();
        // Started by a request that is gone by the time it runs on.
        let asked = async {
            assert!(
                c.spawn(async move {
                    tokio::task::yield_now().await;
                    let _ = tx.send(7);
                })
                .is_some()
            );
        };
        asked.await;
        assert_eq!(rx.await.unwrap(), 7);
        idle(&c).await;
        // Many, at once: each ends and is let go.
        let n = Arc::new(AtomicUsize::new(0));
        for _ in 0..100 {
            let n = n.clone();
            assert!(
                c.spawn(async move {
                    n.fetch_add(1, Ordering::SeqCst);
                })
                .is_some()
            );
        }
        idle(&c).await;
        assert_eq!(n.load(Ordering::SeqCst), 100);
        // One that panics is let go too.
        assert!(c.spawn(async { panic!("hello") }).is_some());
        idle(&c).await;
    }

    /// Stopping aborts the tasks running, dropping what they hold, and
    /// returns once they ended; no task starts after.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fetch_shutdown_aborts_the_tasks_and_starts_none() {
        let c = Coordinator::new();
        let held: Vec<_> = (0..3).map(|_| Arc::new(AtomicBool::new(false))).collect();
        let (tx, mut rx) = tokio::sync::mpsc::channel(3);
        for h in &held {
            let (h, tx) = (Dropped(h.clone()), tx.clone());
            assert!(
                c.spawn(async move {
                    let _h = h;
                    tx.send(()).await.unwrap();
                    std::future::pending::<()>().await
                })
                .is_some()
            );
        }
        for _ in 0..3 {
            rx.recv().await.unwrap();
        }
        assert_eq!(c.running(), 3);
        c.shutdown().await;
        assert!(held.iter().all(|h| h.load(Ordering::SeqCst)));
        assert_eq!(c.running(), 0);
        let ran = Arc::new(AtomicBool::new(false));
        let r = ran.clone();
        assert!(
            c.spawn(async move { r.store(true, Ordering::SeqCst) })
                .is_none()
        );
        tokio::task::yield_now().await;
        assert!(!ran.load(Ordering::SeqCst));
        assert_eq!(c.running(), 0);
        // Again: nothing more to do.
        c.shutdown().await;
        assert_eq!(c.running(), 0);
    }

    /// The server opens its coordinator without a runtime (`pkgpod
    /// admin` does), and stops it with none running. What is asked of
    /// it for no proxy is asked nowhere.
    #[test]
    fn fetch_coordinator_opens_without_a_runtime() {
        let d = tempfile::tempdir().unwrap();
        let app = crate::App::open(crate::config::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(app.fetch.running(), 0);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let at = pkgpod_base::addr::Address::parse(
            "http://127.0.0.1:9/hello",
            pkgpod_base::addr::Use::Named,
        );
        let Ok(pkgpod_base::addr::Address::Http(at)) = at else {
            panic!("{at:?}")
        };
        let w = Want::new(
            Key::get(1, 0, "hello"),
            CacheKind::Meta,
            fetch::From::Url(at),
            1 << 20,
        );
        match rt.block_on(app.fetch.lookup(w)) {
            Answer::Failed(f) => assert_eq!(f, changed()),
            a => panic!("{a:?}"),
        }
        assert_eq!(app.fetch.running(), 0);
        rt.block_on(app.fetch.shutdown());
        assert!(rt.block_on(async { app.fetch.spawn(async {}) }).is_none());
    }
}
