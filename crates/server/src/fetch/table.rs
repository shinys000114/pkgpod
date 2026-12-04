// SPDX-License-Identifier: AGPL-3.0-only

//! The coordinator's invariants (table C of its design), a test for
//! each row, `fetch_c01_...` to `fetch_c28_...`: against a scripted
//! upstream, a backend in memory that guards its commits as the engine
//! is to (by seq, generation and the row validated), and tokio's
//! paused clock, which the coordinator's clock reads too.
//!
//! Some rows are the coordinator's half only: C21 (a proxy's excluded
//! names are its own check, before it asks), C28 (the egress rules are
//! the backend's upstream, here a fake that refuses an origin), and the
//! guards of C4, C5, C6, C15, C18 and C24, which the engine keeps (here
//! the fake): the coordinator gives each commit its flight's seq and
//! generation, and the row it validated.

use std::collections::VecDeque;
use std::sync::Condvar;
use std::sync::atomic::{AtomicU64, AtomicUsize};

use futures_util::StreamExt;
use futures_util::future::join_all;
use http::{HeaderMap, HeaderName, StatusCode, header};
use pkgpod_proto::fetch::{Derived, UpError, UpRequest, UpResponse};
use pkgpod_proto::rules::{BoxFuture, Expect};

use super::*;

/// The paused clock's start, in microseconds (in 2027).
const T0: i64 = 1_800_000_000_000_000;

/// The coordinator's clock as tokio's paused one: it moves as the
/// tests' time does, and may be set back.
struct Paused {
    start: Instant,
    back: AtomicI64,
}

impl Paused {
    fn new() -> Arc<Paused> {
        Arc::new(Paused {
            start: Instant::now(),
            back: AtomicI64::new(0),
        })
    }

    fn set_back(&self, d: Duration) {
        self.back.fetch_add(d.as_micros() as i64, Ordering::SeqCst);
    }
}

impl Clock for Paused {
    fn micros(&self) -> i64 {
        T0 + self.start.elapsed().as_micros() as i64 - self.back.load(Ordering::SeqCst)
    }
}

/// A part of a scripted body.
#[derive(Clone)]
enum Part {
    Bytes(Bytes),
    Wait(Duration),
    Fail(UpError),
    Hang,
}

/// What the scripted upstream answers a request with.
#[derive(Clone)]
struct Reply {
    /// Before its headers.
    wait: Duration,
    status: u16,
    headers: Vec<(HeaderName, String)>,
    /// Where it says it answered from (none: where it was asked).
    from: Option<String>,
    parts: Vec<Part>,
    /// No answer, this instead.
    fail: Option<UpError>,
}

impl Reply {
    fn new(status: u16) -> Reply {
        Reply {
            wait: Duration::ZERO,
            status,
            headers: Vec::new(),
            from: None,
            parts: Vec::new(),
            fail: None,
        }
    }

    /// A 200 of `body`, its length said, in one part.
    fn ok(body: &[u8]) -> Reply {
        Reply::new(200).len(body.len() as u64).part(body)
    }

    /// A 200 of `body`, its length said, in parts of `size`, `gap`
    /// between them.
    fn parts(body: &[u8], size: usize, gap: Duration) -> Reply {
        let mut r = Reply::new(200).len(body.len() as u64);
        for (i, c) in body.chunks(size).enumerate() {
            if i > 0 && !gap.is_zero() {
                r.parts.push(Part::Wait(gap));
            }
            r = r.part(c);
        }
        r
    }

    fn fail(e: UpError) -> Reply {
        Reply {
            fail: Some(e),
            ..Reply::new(0)
        }
    }

    fn len(self, n: u64) -> Reply {
        self.header(header::CONTENT_LENGTH, &n.to_string())
    }

    fn header(mut self, k: HeaderName, v: &str) -> Reply {
        self.headers.push((k, v.to_string()));
        self
    }

    fn part(mut self, b: &[u8]) -> Reply {
        self.parts.push(Part::Bytes(Bytes::copy_from_slice(b)));
        self
    }

    fn then(mut self, p: Part) -> Reply {
        self.parts.push(p);
        self
    }

    fn after(mut self, d: Duration) -> Reply {
        self.wait = d;
        self
    }

    fn from(mut self, url: &str) -> Reply {
        self.from = Some(url.to_string());
        self
    }
}

/// What the scripted upstream's bodies were read for.
#[derive(Default)]
struct Counts {
    /// Bytes read of them.
    read: AtomicU64,
    /// Bodies dropped (their connection closed), read to the end or not.
    closed: AtomicUsize,
}

/// Counts its body as closed once dropped.
struct Closing(Arc<Counts>);

impl Drop for Closing {
    fn drop(&mut self) {
        self.0.closed.fetch_add(1, Ordering::SeqCst);
    }
}

type Script = Box<dyn Fn(&UpRequest) -> Reply + Send>;

/// An upstream that answers with its queue's next reply, or else its
/// script's, and records what it was asked.
#[derive(Default)]
struct Stub {
    asked: Mutex<Vec<UpRequest>>,
    queue: Mutex<VecDeque<Reply>>,
    script: Mutex<Option<Script>>,
    counts: Arc<Counts>,
}

impl Stub {
    fn queue(&self, r: impl IntoIterator<Item = Reply>) {
        self.queue.lock().unwrap().extend(r);
    }

    fn script(&self, f: impl Fn(&UpRequest) -> Reply + Send + 'static) {
        *self.script.lock().unwrap() = Some(Box::new(f));
    }

    fn asked(&self) -> Vec<UpRequest> {
        self.asked.lock().unwrap().clone()
    }

    fn gets(&self) -> usize {
        self.asked().iter().filter(|r| r.verb == Verb::Get).count()
    }
}

impl Upstream for Stub {
    fn send(&self, req: UpRequest) -> BoxFuture<'static, Result<UpResponse, UpError>> {
        let queued = self.queue.lock().unwrap().pop_front();
        let reply = queued.or_else(|| self.script.lock().unwrap().as_ref().map(|f| f(&req)));
        let url = req.url.clone();
        self.asked.lock().unwrap().push(req);
        let counts = self.counts.clone();
        Box::pin(async move {
            let Some(r) = reply else {
                return Err(UpError::Refused(format!("{url}: nothing scripted")));
            };
            tokio::time::sleep(r.wait).await;
            if let Some(e) = r.fail {
                return Err(e);
            }
            let mut headers = HeaderMap::new();
            for (k, v) in r.headers {
                headers.insert(k, v.parse().unwrap());
            }
            let parts: VecDeque<Part> = r.parts.into();
            let state = (parts, Closing(counts.clone()), counts);
            let body = futures_util::stream::unfold(state, |(mut parts, g, c)| async move {
                loop {
                    match parts.pop_front()? {
                        Part::Bytes(b) => {
                            c.read.fetch_add(b.len() as u64, Ordering::SeqCst);
                            return Some((Ok(b), (parts, g, c)));
                        }
                        Part::Wait(d) => tokio::time::sleep(d).await,
                        Part::Fail(e) => return Some((Err(e), (VecDeque::new(), g, c))),
                        Part::Hang => std::future::pending::<()>().await,
                    }
                }
            })
            .boxed();
            Ok(UpResponse {
                status: StatusCode::from_u16(r.status).unwrap(),
                headers,
                final_url: r.from.unwrap_or(url),
                body,
            })
        })
    }
}

/// The egress rules, as the fake backend has them: origins it refuses,
/// the stub for the rest.
struct Egress {
    stub: Arc<Stub>,
    deny: Vec<String>,
}

impl Upstream for Egress {
    fn send(&self, req: UpRequest) -> BoxFuture<'static, Result<UpResponse, UpError>> {
        if self.deny.iter().any(|d| req.url.starts_with(d.as_str())) {
            let url = req.url;
            return Box::pin(async move {
                Err(UpError::Refused(format!(
                    "{url} is not reachable from this proxy"
                )))
            });
        }
        self.stub.send(req)
    }
}

/// A point a backend call stops at until opened (once), and is seen
/// to reach. Opened as the test lets go of it, whatever happens, so
/// that the runtime can stop.
struct Hold(Arc<Gate>);

impl Drop for Hold {
    fn drop(&mut self) {
        self.0.open();
    }
}

impl std::ops::Deref for Hold {
    type Target = Gate;
    fn deref(&self) -> &Gate {
        &self.0
    }
}

impl Hold {
    async fn reached(&self) {
        self.0.reached().await;
    }
}

#[derive(Default)]
struct Gate {
    /// Reached, opened.
    m: Mutex<(bool, bool)>,
    c: Condvar,
}

impl Gate {
    fn pass(&self) {
        let mut g = self.m.lock().unwrap();
        g.0 = true;
        self.c.notify_all();
        while !g.1 {
            g = self.c.wait(g).unwrap();
        }
    }

    fn open(&self) {
        self.m.lock().unwrap().1 = true;
        self.c.notify_all();
    }

    /// Returns once a call reached it.
    async fn reached(self: &Arc<Gate>) {
        let g = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut m = g.m.lock().unwrap();
            while !m.0 {
                m = g.c.wait(m).unwrap();
            }
        })
        .await
        .unwrap();
    }
}

/// A row as the fake keeps it.
#[derive(Clone, Debug)]
struct Held {
    row: CacheRow,
    seq: i64,
    generation: i64,
}

/// The backend: rows in memory, guarded as [`Backend::commit`] and
/// [`Backend::renew`] say; a store on disk; the stub behind its egress.
struct Fake {
    _dir: tempfile::TempDir,
    store: Store,
    rows: Mutex<HashMap<(i64, String), Held>>,
    /// Proxies, and their generations.
    gens: Mutex<HashMap<i64, i64>>,
    /// Commits and renewals: the path, the seq, what they did.
    log: Mutex<Vec<(String, i64, Kept)>>,
    /// A commit or renewal of the path stops (once).
    holds: Mutex<HashMap<String, Arc<Gate>>>,
    /// A read of the path reads, then stops (once).
    read_holds: Mutex<HashMap<String, Arc<Gate>>>,
    /// A commit of the path fails (the database's failure).
    fails: Mutex<Vec<String>>,
    stub: Arc<Stub>,
    /// The upstreams made, by proxy and generation.
    made: Mutex<Vec<(i64, i64)>>,
    deny: Mutex<Vec<String>>,
    /// Proxies whose upstream cannot be made.
    unmade: Mutex<Vec<i64>>,
}

impl Fake {
    fn new(stub: Arc<Stub>) -> Fake {
        let dir = tempfile::tempdir().unwrap();
        Fake {
            store: Store::new(dir.path().join("store")),
            _dir: dir,
            rows: Mutex::default(),
            gens: Mutex::new((1..=9).map(|r| (r, 0)).collect()),
            log: Mutex::default(),
            holds: Mutex::default(),
            read_holds: Mutex::default(),
            fails: Mutex::default(),
            stub,
            made: Mutex::default(),
            deny: Mutex::default(),
            unmade: Mutex::default(),
        }
    }

    fn hold(&self, path: &str) -> Hold {
        let g = Arc::new(Gate::default());
        self.holds
            .lock()
            .unwrap()
            .insert(path.to_string(), g.clone());
        Hold(g)
    }

    fn hold_read(&self, path: &str) -> Hold {
        let g = Arc::new(Gate::default());
        self.read_holds
            .lock()
            .unwrap()
            .insert(path.to_string(), g.clone());
        Hold(g)
    }

    fn pass(holds: &Mutex<HashMap<String, Arc<Gate>>>, path: &str) {
        let g = holds.lock().unwrap().remove(path);
        if let Some(g) = g {
            g.pass();
        }
    }

    fn generation_of(&self, repo: i64) -> Option<i64> {
        self.gens.lock().unwrap().get(&repo).copied()
    }

    /// Proxy `repo`'s upstream changed: its generation now.
    fn bump(&self, repo: i64) -> i64 {
        let mut g = self.gens.lock().unwrap();
        let n = g.get_mut(&repo).unwrap();
        *n += 1;
        *n
    }

    /// What is kept at `path`, of the proxy's generation now.
    fn get(&self, repo: i64, path: &str) -> Option<Held> {
        let g = self.generation_of(repo)?;
        self.rows
            .lock()
            .unwrap()
            .get(&(repo, path.to_string()))
            .filter(|h| h.generation == g)
            .cloned()
    }

    /// Keeps `body` at `path` of proxy `repo` (its generation now), as
    /// of `fetched`, with `seq`.
    fn put(&self, repo: i64, path: &str, kind: CacheKind, body: &[u8], fetched: i64, seq: i64) {
        let (sha, size) = self.store.put_bytes(body).unwrap();
        let row = CacheRow {
            path: path.to_string(),
            kind,
            sha256: (kind != CacheKind::Miss).then_some(sha),
            size,
            content_type: String::new(),
            etag: format!("\"{}\"", sha.hex()),
            last_modified: String::new(),
            fetched,
            used: fetched,
            pinned: false,
            name: String::new(),
            version: String::new(),
        };
        let generation = self.generation_of(repo).unwrap();
        self.rows.lock().unwrap().insert(
            (repo, path.to_string()),
            Held {
                row,
                seq,
                generation,
            },
        );
    }

    fn log(&self) -> Vec<(String, i64, Kept)> {
        self.log.lock().unwrap().clone()
    }

    /// Files being written to the store.
    fn spools(&self) -> usize {
        std::fs::read_dir(self.store.root().join("tmp")).map_or(0, |d| d.count())
    }
}

impl Backend for Fake {
    fn last_seq(&self) -> Result<i64, Failed> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .values()
            .map(|h| h.seq)
            .max()
            .unwrap_or(0))
    }

    fn generation(&self, repo: i64) -> Result<Option<i64>, Failed> {
        Ok(self.generation_of(repo))
    }

    fn row(&self, repo: i64, path: &str) -> Result<Option<CacheRow>, Failed> {
        let row = self.get(repo, path).map(|h| h.row);
        Fake::pass(&self.read_holds, path);
        Ok(row)
    }

    fn store(&self, _: i64) -> Result<Store, Failed> {
        Ok(self.store.clone())
    }

    fn commit(
        &self,
        repo: i64,
        generation: i64,
        seq: i64,
        rows: &[CacheRow],
    ) -> Result<Kept, Failed> {
        Fake::pass(&self.holds, &rows[0].path);
        if self.fails.lock().unwrap().contains(&rows[0].path) {
            return Err(Failed { full: false });
        }
        let k = if self.generation_of(repo) != Some(generation) {
            Kept::Changed
        } else {
            let mut kept = self.rows.lock().unwrap();
            // A miss never replaces a pinned file or document.
            let miss = rows[0].kind == CacheKind::Miss;
            let pinned = |h: &Held| h.row.pinned && h.row.kind != CacheKind::Miss;
            if kept
                .get(&(repo, rows[0].path.clone()))
                .is_some_and(|h| h.generation == generation && (h.seq >= seq || miss && pinned(h)))
            {
                Kept::Newer
            } else {
                for (i, r) in rows.iter().enumerate() {
                    let at = (repo, r.path.clone());
                    let had = kept.get(&at).filter(|h| h.generation == generation);
                    if i > 0 && had.is_some() {
                        continue;
                    }
                    let mut row = r.clone();
                    row.pinned = had.is_some_and(|h| h.row.pinned) && r.kind != CacheKind::Miss;
                    kept.insert(
                        at,
                        Held {
                            row,
                            seq,
                            generation,
                        },
                    );
                }
                Kept::Kept
            }
        };
        self.log
            .lock()
            .unwrap()
            .push((rows[0].path.clone(), seq, k));
        Ok(k)
    }

    fn renew(
        &self,
        repo: i64,
        generation: i64,
        seq: i64,
        path: &str,
        validated: Option<&Digest>,
        fetched: i64,
    ) -> Result<Kept, Failed> {
        Fake::pass(&self.holds, path);
        let k = if self.generation_of(repo) != Some(generation) {
            Kept::Changed
        } else {
            match self.rows.lock().unwrap().get_mut(&(repo, path.to_string())) {
                Some(h)
                    if h.generation == generation
                        && h.seq < seq
                        && h.row.sha256.as_ref() == validated =>
                {
                    h.row.fetched = fetched;
                    h.seq = seq;
                    Kept::Kept
                }
                _ => Kept::Newer,
            }
        };
        self.log.lock().unwrap().push((path.to_string(), seq, k));
        Ok(k)
    }

    fn upstream(&self, repo: i64, generation: i64) -> Result<Arc<dyn Upstream>, Fault> {
        self.made.lock().unwrap().push((repo, generation));
        if self.unmade.lock().unwrap().contains(&repo) {
            return Err(Fault::Upstream(
                Failure::Nowhere,
                "its upstream is not an address it may reach".into(),
            ));
        }
        Ok(Arc::new(Egress {
            stub: self.stub.clone(),
            deny: self.deny.lock().unwrap().clone(),
        }))
    }
}

/// A coordinator, its backend, the upstream behind it, the clock.
struct World {
    c: Coordinator,
    fake: Arc<Fake>,
    stub: Arc<Stub>,
    clock: Arc<Paused>,
}

fn world() -> World {
    let stub = Arc::new(Stub::default());
    let fake = Arc::new(Fake::new(stub.clone()));
    let clock = Paused::new();
    let c = Coordinator::with(fake.clone(), clock.clone()).unwrap();
    World {
        c,
        fake,
        stub,
        clock,
    }
}

/// `text`, a URL a proxy asks.
fn url(text: &str) -> fetch::From {
    match pkgpod_base::addr::Address::parse(text, pkgpod_base::addr::Use::Named) {
        Ok(pkgpod_base::addr::Address::Http(a)) => fetch::From::Url(a),
        a => panic!("{text}: {a:?}"),
    }
}

fn at(path: &str) -> fetch::From {
    url(&format!("http://127.0.0.1:9/{path}"))
}

/// A document of proxy 1, fresh for half an hour.
fn meta(path: &str) -> Want {
    let mut w = Want::new(Key::get(1, 0, path), CacheKind::Meta, at(path), 256 << 20);
    w.ttl = 1800;
    w
}

/// A document of proxy 1 asked for again whenever kept.
fn stale(path: &str) -> Want {
    let mut w = meta(path);
    w.ttl = 0;
    w
}

/// A file of proxy 1.
fn file(path: &str) -> Want {
    Want::new(Key::get(1, 0, path), CacheKind::File, at(path), 4 << 30)
}

/// `n` bytes, not all alike.
fn body(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

/// A follower's bytes, to the end or its error.
async fn all(f: Follower) -> std::io::Result<Vec<u8>> {
    read(f.body()).await
}

async fn read(
    mut s: futures_util::stream::BoxStream<'static, std::io::Result<Bytes>>,
) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(c) = s.next().await {
        out.extend_from_slice(&c?);
    }
    Ok(out)
}

fn stream(a: Answer) -> Follower {
    match a {
        Answer::Stream(f) => f,
        a => panic!("not a stream: {a:?}"),
    }
}

fn fresh_row(a: Answer) -> CacheRow {
    match a {
        Answer::Fresh(r) => r,
        a => panic!("not fresh: {a:?}"),
    }
}

fn stale_row(a: Answer) -> CacheRow {
    match a {
        Answer::Stale(r) => r,
        a => panic!("not stale: {a:?}"),
    }
}

fn failed(a: Answer) -> Fault {
    match a {
        Answer::Failed(f) => f,
        a => panic!("not failed: {a:?}"),
    }
}

/// Waits, time standing still, until `f` holds (the tasks it waits for
/// run meanwhile).
async fn until(f: impl Fn() -> bool) {
    for _ in 0..10_000 {
        if f() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("not so after 10000 turns");
}

/// Waits, time standing still, until the fake logged `n` commits and
/// renewals (one may be on the blocking pool, past a gate just opened).
async fn logged(fake: &Fake, n: usize) {
    while fake.log().len() < n {
        tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(1)))
            .await
            .unwrap();
    }
}

impl World {
    /// `w`, with what its proxy keeps at its path.
    fn have(&self, mut w: Want) -> Want {
        w.have = self.fake.get(w.key.repo, &w.key.path).map(|h| h.row);
        w
    }

    async fn ask(&self, w: Want) -> Answer {
        self.c.lookup(self.have(w)).await
    }

    fn bytes(&self, row: &CacheRow) -> Vec<u8> {
        std::fs::read(self.fake.store.path(row.sha256.as_ref().unwrap())).unwrap()
    }

    /// The bytes an answer gives.
    async fn body_of(&self, a: Answer) -> Vec<u8> {
        match a {
            Answer::Fresh(r) => self.bytes(&r),
            Answer::Stream(f) => all(f).await.unwrap(),
            a => panic!("no body: {a:?}"),
        }
    }

    /// Now, in seconds, as the coordinator reads it.
    fn now(&self) -> i64 {
        self.clock.micros() / 1_000_000
    }

    /// Waits until no flight runs, nor its task (time going on).
    async fn settle(&self) {
        for _ in 0..100_000 {
            let n = self.c.census();
            if n.flights == 0 && n.sides == 0 && self.c.running() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("flights still run: {:?}", self.c.census());
    }

    /// Nothing held: no flight, no quiet, no connection, no spool (what
    /// proxies' URLs are asked through is kept while they are).
    fn assert_empty(&self) {
        let n = self.c.census();
        assert_eq!(
            Census {
                clients: n.clients,
                ..Census::default()
            },
            n
        );
        assert_eq!(self.fake.spools(), 0);
    }
}

/// C1: one upstream request per key in flight. Twenty cold misses of a
/// document, then of a file, at once: one GET each, the same bytes for
/// all.
#[tokio::test(start_paused = true)]
async fn fetch_c01_one_upstream_request_per_key() {
    let w = world();
    let doc = br#"{"name":"hello"}"#;
    w.stub.queue([Reply::ok(doc).after(Duration::from_secs(1))]);
    let answers = join_all((0..20).map(|_| w.ask(meta("hello")))).await;
    let rows: Vec<CacheRow> = answers.into_iter().map(fresh_row).collect();
    assert!(rows.iter().all(|r| r.sha256 == rows[0].sha256));
    assert_eq!(w.bytes(&rows[0]), doc);
    assert_eq!(w.stub.gets(), 1);

    let tgz = body(300_000);
    w.stub.queue([
        Reply::parts(&tgz, 50_000, Duration::from_millis(10)).after(Duration::from_secs(1))
    ]);
    let answers = join_all((0..20).map(|_| w.ask(file("hello/-/hello-1.0.0.tgz")))).await;
    assert!(answers.iter().all(|a| matches!(a, Answer::Stream(_))));
    let bodies = join_all(answers.into_iter().map(|a| w.body_of(a))).await;
    assert!(bodies.iter().all(|b| *b == tgz));
    assert_eq!(w.stub.gets(), 2);
    w.settle().await;
    let kept = w.fake.get(1, "hello/-/hello-1.0.0.tgz").unwrap().row;
    assert_eq!(w.bytes(&kept), tgz);
    w.assert_empty();
}

/// C2: a follower leaving cuts no other. The first leaves at 30%; the
/// other gets every byte, and the file is kept.
#[tokio::test(start_paused = true)]
async fn fetch_c02_a_leaving_follower_cuts_no_other() {
    let w = world();
    let big = body(3_000_000);
    w.stub
        .queue([Reply::parts(&big, 64 << 10, Duration::from_millis(5))]);
    let first = stream(w.ask(file("hello.bin")).await);
    let second = stream(w.ask(file("hello.bin")).await);
    let lead = async move {
        let mut s = first.body();
        let mut n = 0;
        while n < 900_000 {
            n += s.next().await.unwrap().unwrap().len();
        }
        n
    };
    let (n, got) = tokio::join!(lead, all(second));
    assert!((900_000..1_200_000).contains(&n), "{n}");
    assert_eq!(got.unwrap(), big);
    w.settle().await;
    let kept = w.fake.get(1, "hello.bin").unwrap().row;
    assert_eq!(kept.size, 3_000_000);
    assert_eq!(w.bytes(&kept), big);
    assert_eq!(w.stub.gets(), 1);
    w.assert_empty();
}

/// C3: a file is kept when every follower leaves.
#[tokio::test(start_paused = true)]
async fn fetch_c03_a_file_is_kept_when_every_follower_leaves() {
    let w = world();
    let big = body(1_000_000);
    w.stub
        .queue([Reply::parts(&big, 50_000, Duration::from_millis(50))]);
    let leave = |f: Follower| async move {
        let mut s = f.body();
        let mut n = 0;
        while n < 100_000 {
            n += s.next().await.unwrap().unwrap().len();
        }
    };
    let a = stream(w.ask(file("hello.bin")).await);
    let b = stream(w.ask(file("hello.bin")).await);
    tokio::join!(leave(a), leave(b));
    assert_eq!(w.c.census().detached, 1);
    w.settle().await;
    let kept = w.fake.get(1, "hello.bin").unwrap().row;
    assert_eq!(w.bytes(&kept), big);
    w.assert_empty();
}

/// C4: the answer sent later wins, whichever lands first. A then B: B.
/// B then A (A's commit late, its flight given up at its cap): B.
#[tokio::test(start_paused = true)]
async fn fetch_c04_the_answer_sent_later_wins() {
    let w = Arc::new(world());
    // A then B.
    w.stub.queue([Reply::ok(b"a"), Reply::ok(b"b")]);
    let a = fresh_row(w.ask(stale("hello")).await);
    let b = fresh_row(w.ask(stale("hello")).await);
    assert_eq!((w.bytes(&a), w.bytes(&b)), (b"a".to_vec(), b"b".to_vec()));
    let log = w.fake.log();
    assert_eq!(log.len(), 2);
    assert!(log[0].1 < log[1].1, "{log:?}");
    assert_eq!(w.bytes(&w.fake.get(1, "hello").unwrap().row), b"b");

    // B then A: A's commit waits until B is kept.
    w.stub.queue([Reply::ok(b"a"), Reply::ok(b"b")]);
    let gate = w.fake.hold("acme");
    let w2 = w.clone();
    let a = tokio::spawn(async move { w2.ask(stale("acme")).await });
    gate.reached().await;
    // A's flight is given up at its cap; its commit is on its way.
    tokio::time::advance(WHOLE + Duration::from_secs(1)).await;
    let f = failed(a.await.unwrap());
    assert!(
        matches!(f, Fault::Upstream(Failure::Unanswered, _)),
        "{f:?}"
    );
    let b = fresh_row(w.ask(stale("acme")).await);
    assert_eq!(w.bytes(&b), b"b");
    gate.open();
    logged(&w.fake, 4).await;
    let log = w.fake.log();
    let (sb, sa) = (&log[2], &log[3]);
    assert_eq!((sb.2, sa.2), (Kept::Kept, Kept::Newer), "{log:?}");
    assert!(sa.1 < sb.1);
    assert_eq!(w.bytes(&w.fake.get(1, "acme").unwrap().row), b"b");
    w.settle().await;
    w.assert_empty();
}

/// C5: the same second does not matter: answers sent within one
/// second, one microsecond even, are ordered by when they were sent.
#[tokio::test(start_paused = true)]
async fn fetch_c05_the_same_second_does_not_matter() {
    let w = Arc::new(world());
    // A then B, the clock not moving between them.
    w.stub.queue([Reply::ok(b"a"), Reply::ok(b"b")]);
    w.ask(stale("hello")).await;
    w.ask(stale("hello")).await;
    let log = w.fake.log();
    assert_eq!(log[1].1, log[0].1 + 1, "{log:?}");
    assert_eq!(w.bytes(&w.fake.get(1, "hello").unwrap().row), b"b");

    // B then A, B sent in the second A was (the clock set back).
    w.stub.queue([Reply::ok(b"a"), Reply::ok(b"b")]);
    let gate = w.fake.hold("acme");
    let w2 = w.clone();
    let a = tokio::spawn(async move { w2.ask(stale("acme")).await });
    gate.reached().await;
    let cap = WHOLE + Duration::from_secs(1);
    tokio::time::advance(cap).await;
    failed(a.await.unwrap());
    w.clock.set_back(cap);
    w.ask(stale("acme")).await;
    gate.open();
    logged(&w.fake, 4).await;
    let log = w.fake.log();
    let (sb, sa) = (&log[2], &log[3]);
    assert_eq!(sb.1 / 1_000_000, sa.1 / 1_000_000, "one second: {log:?}");
    assert!(sa.1 < sb.1);
    assert_eq!((sb.2, sa.2), (Kept::Kept, Kept::Newer));
    assert_eq!(w.bytes(&w.fake.get(1, "acme").unwrap().row), b"b");
}

/// C6: a 304 renews only the row it validated: one that lands after a
/// newer row was kept leaves it as it is.
#[tokio::test(start_paused = true)]
async fn fetch_c06_a_304_renews_only_the_row_it_validated() {
    let w = Arc::new(world());
    w.fake
        .put(1, "hello", CacheKind::Meta, b"x", w.now() - 3600, 1);
    let x = w.fake.get(1, "hello").unwrap().row;
    // A, for X: a 304, its renewal late.
    w.stub.queue([
        Reply::new(304),
        Reply::ok(b"y").header(header::ETAG, "\"y\""),
    ]);
    let gate = w.fake.hold("hello");
    let w2 = w.clone();
    let a = tokio::spawn(async move { w2.ask(meta("hello")).await });
    gate.reached().await;
    assert_eq!(
        w.stub.asked()[0].headers[header::IF_NONE_MATCH],
        x.etag.as_str()
    );
    tokio::time::advance(STALE_WAIT + Duration::from_secs(1)).await;
    assert_eq!(stale_row(a.await.unwrap()).sha256, x.sha256);
    // Its flight given up, the quiet over: B keeps Y.
    tokio::time::advance(QUIET + Duration::from_secs(10)).await;
    until(|| w.c.census().flights == 0).await;
    let y = fresh_row(w.ask(meta("hello")).await);
    assert_eq!(w.bytes(&y), b"y");
    let kept_y = w.fake.get(1, "hello").unwrap();
    gate.open();
    logged(&w.fake, 2).await;
    let log = w.fake.log();
    assert_eq!((log[0].2, log[1].2), (Kept::Kept, Kept::Newer), "{log:?}");
    let now = w.fake.get(1, "hello").unwrap();
    assert_eq!(
        (now.seq, now.row.fetched, now.row.sha256),
        (kept_y.seq, kept_y.row.fetched, y.sha256)
    );
    // One that validates what is kept renews it.
    w.stub.queue([Reply::new(304)]);
    let renewed = fresh_row(w.ask(stale("hello")).await);
    assert_eq!(renewed.sha256, y.sha256);
    assert_eq!(w.fake.log().last().unwrap().2, Kept::Kept);
    assert!(w.fake.get(1, "hello").unwrap().seq > kept_y.seq);
}

/// C7: an old upstream never answers nor lands. Its flight is aborted
/// as the upstream changes, its follower cut; a request of the new
/// generation asks the new host; one of the old asks nothing; and a
/// commit of the old one after the change is refused, its follower
/// reading the file it asked for whole (a proxy's client asked the old
/// upstream, and is answered by it, as before the change).
#[tokio::test(start_paused = true)]
async fn fetch_c07_an_old_upstream_never_answers_or_lands() {
    let w = world();
    w.stub.queue([
        Reply::new(200).len(4).part(b"he").then(Part::Hang),
        Reply::ok(b"acme"),
    ]);
    let mut a = file("hello.tgz");
    a.from = url("http://127.0.0.1:9/hello.tgz");
    let mut s = stream(w.ask(a.clone()).await).body();
    let cut = tokio::spawn(async move {
        while let Some(c) = s.next().await {
            if c.is_err() {
                return true;
            }
        }
        false
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(w.fake.bump(1), 1);
    w.c.abort_repo(1, 1);
    assert!(cut.await.unwrap(), "the old one's follower is cut");
    // A request of the old generation asks nothing.
    assert_eq!(failed(w.ask(a).await), changed());
    assert_eq!(w.stub.gets(), 1);
    // One of the new asks the new host.
    let mut b = file("hello.tgz");
    b.key.generation = 1;
    b.from = url("http://127.0.0.1:10/hello.tgz");
    assert_eq!(w.body_of(w.ask(b).await).await, b"acme");
    let urls: Vec<String> = w.stub.asked().into_iter().map(|r| r.url).collect();
    assert_eq!(
        urls,
        [
            "http://127.0.0.1:9/hello.tgz",
            "http://127.0.0.1:10/hello.tgz"
        ]
    );
    w.settle().await;
    assert_eq!(w.fake.get(1, "hello.tgz").unwrap().generation, 1);
    // What the old generation was asked through is gone.
    assert!(!w.c.inner.shared().clients.contains_key(&(1, 0)));

    // The old one's commit after the change, before it is aborted.
    w.stub.queue([Reply::ok(b"hello")]);
    let gate = w.fake.hold("other.tgz");
    let mut c = file("other.tgz");
    c.key.generation = 1;
    let f = stream(w.ask(c).await);
    let reading = tokio::spawn(all(f));
    gate.reached().await;
    w.fake.bump(1);
    gate.open();
    assert_eq!(reading.await.unwrap().unwrap(), b"hello");
    assert!(w.fake.get(1, "other.tgz").is_none());
    assert_eq!(w.fake.log().last().unwrap().2, Kept::Changed);
    w.settle().await;
    w.assert_empty();
}

/// C8: what is kept is served within the bound while the upstream
/// hangs on its headers, and only the first request waits: another for
/// the same path is answered at once (its flight is known slow).
#[tokio::test(start_paused = true)]
async fn fetch_c08_stale_is_served_within_the_bound() {
    let w = world();
    w.fake
        .put(1, "hello", CacheKind::Meta, b"x", w.now() - 3600, 1);
    w.stub
        .queue([Reply::ok(b"y").after(Duration::from_secs(1000))]);
    let t = Instant::now();
    stale_row(w.ask(meta("hello")).await);
    let waited = t.elapsed();
    assert!(
        waited >= STALE_WAIT && waited < STALE_WAIT + Duration::from_millis(100),
        "{waited:?}"
    );
    let t = Instant::now();
    stale_row(w.ask(meta("hello")).await);
    assert!(t.elapsed() < Duration::from_millis(100));
    // The flight alone, the proxy's quiet ended: still at once.
    w.c.inner.end_quiet(1, 0);
    let t = Instant::now();
    stale_row(w.ask(meta("hello")).await);
    assert!(t.elapsed() < Duration::from_millis(100));
    assert_eq!(w.stub.gets(), 1);
}

/// C9: the bound covers a document's body: headers at once, a byte a
/// second after, and what is kept is served at the bound.
#[tokio::test(start_paused = true)]
async fn fetch_c09_the_bound_covers_a_documents_body() {
    let w = world();
    w.fake
        .put(1, "hello", CacheKind::Meta, b"x", w.now() - 3600, 1);
    w.stub
        .queue([Reply::parts(&body(20), 1, Duration::from_secs(1))]);
    let t = Instant::now();
    let row = stale_row(w.ask(meta("hello")).await);
    assert_eq!(w.bytes(&row), b"x");
    let waited = t.elapsed();
    assert!(
        waited >= STALE_WAIT && waited < STALE_WAIT + Duration::from_millis(100),
        "{waited:?}"
    );
}

/// C10: a late answer still lands: the row is renewed, and the quiet
/// ends.
#[tokio::test(start_paused = true)]
async fn fetch_c10_a_late_answer_still_lands() {
    let w = world();
    w.fake
        .put(1, "hello", CacheKind::Meta, b"x", w.now() - 3600, 1);
    w.stub
        .queue([Reply::ok(b"y").after(Duration::from_secs(20))]);
    stale_row(w.ask(meta("hello")).await);
    assert_eq!(w.c.census().quiet, 1);
    w.settle().await;
    let kept = w.fake.get(1, "hello").unwrap().row;
    assert_eq!(w.bytes(&kept), b"y");
    assert_eq!(w.c.census().quiet, 0);
    assert_eq!(w.bytes(&fresh_row(w.ask(meta("hello")).await)), b"y");
    assert_eq!(w.stub.gets(), 1);
    w.assert_empty();
}

/// C11: quiet, by proxy and generation: once its upstream did not
/// answer in time, a minute of requests for what it keeps ask nothing
/// and wait for nothing; one of another generation asks.
#[tokio::test(start_paused = true)]
async fn fetch_c11_quiet_asks_nothing_for_a_minute() {
    let w = world();
    let old = w.now() - 3600;
    w.fake.put(1, "hello", CacheKind::Meta, b"hello", old, 1);
    for i in 0..10 {
        let p = format!("p{i}");
        w.fake.put(1, &p, CacheKind::Meta, p.as_bytes(), old, 1);
    }
    w.stub
        .queue([Reply::ok(b"y").after(Duration::from_secs(1000))]);
    stale_row(w.ask(meta("hello")).await);
    for i in 0..10 {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let p = format!("p{i}");
        let t = Instant::now();
        let row = stale_row(w.ask(meta(&p)).await);
        assert!(t.elapsed() < Duration::from_millis(100));
        assert_eq!(w.bytes(&row), p.as_bytes());
    }
    assert_eq!(w.stub.gets(), 1);
    // Another generation is not quiet.
    w.fake.bump(1);
    w.fake.put(1, "p0", CacheKind::Meta, b"p0", old, 2);
    w.stub.queue([Reply::ok(b"new")]);
    let mut m = meta("p0");
    m.key.generation = 1;
    assert_eq!(w.bytes(&fresh_row(w.ask(m).await)), b"new");
    assert_eq!(w.stub.gets(), 2);
    // The old one's quiet goes with its generation.
    assert_eq!(w.c.census().quiet, 1);
    w.c.abort_repo(1, 1);
    assert_eq!(w.c.census().quiet, 0);
}

/// C12: a document's flight is given up at a minute, and its body is
/// not read after: its connection closed, nothing kept.
#[tokio::test(start_paused = true)]
async fn fetch_c12_a_documents_flight_is_capped_at_a_minute() {
    let w = world();
    w.stub.queue([Reply::new(200)
        .len(4)
        .part(b"he")
        .then(Part::Wait(Duration::from_secs(120)))
        .part(b"ll")]);
    let t = Instant::now();
    let f = failed(w.ask(meta("hello")).await);
    assert!(
        matches!(f, Fault::Upstream(Failure::Unanswered, _)),
        "{f:?}"
    );
    assert_eq!(t.elapsed(), WHOLE);
    let counts = &w.stub.counts;
    assert_eq!(counts.closed.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(counts.read.load(Ordering::SeqCst), 2);
    assert!(w.fake.get(1, "hello").is_none());
    w.assert_empty();
}

/// C13: size limits, before and as a body is read: a length said over
/// the limit reads none of it; a body that goes past it is cut, its
/// followers given an error; nothing kept.
#[tokio::test(start_paused = true)]
async fn fetch_c13_size_limits_before_and_while_reading() {
    let w = world();
    w.stub.queue([Reply::ok(&body(2000))]);
    let mut big = file("big.bin");
    big.limit = 1000;
    let f = failed(w.ask(big.clone()).await);
    assert!(matches!(f, Fault::Upstream(Failure::Unusable, _)), "{f:?}");
    assert_eq!(w.stub.counts.read.load(Ordering::SeqCst), 0);
    assert_eq!(w.stub.counts.closed.load(Ordering::SeqCst), 1);

    // No length said: cut where it goes past.
    let mut r = Reply::new(200);
    for _ in 0..3 {
        r = r
            .then(Part::Wait(Duration::from_millis(10)))
            .part(&body(600));
    }
    w.stub.queue([r]);
    let got = all(stream(w.ask(big.clone()).await)).await;
    assert!(got.is_err());
    // A document too.
    w.stub
        .queue([Reply::new(200).part(&body(600)).part(&body(600))]);
    let mut m = meta("big.json");
    m.limit = 1000;
    let f = failed(w.ask(m).await);
    assert!(matches!(f, Fault::Upstream(Failure::Unusable, _)), "{f:?}");
    w.settle().await;
    assert!(w.fake.get(1, "big.bin").is_none());
    assert!(w.fake.get(1, "big.json").is_none());
    w.assert_empty();
}

/// C14: a file not of its digest never ends cleanly and is never kept:
/// every follower gets an error before its last byte, and the next
/// request fetches it again. An npm tarball's sha512; an OCI blob's
/// sha256.
#[tokio::test(start_paused = true)]
async fn fetch_c14_a_wrong_digest_never_ends_cleanly() {
    use sha2::Digest as _;
    let w = world();
    let tgz = body(200_000);
    let right = sha2::Sha512::digest(&tgz).to_vec();
    let blob = body(150_000);
    let blob_sha = Digest::of(&blob).hex();
    for (path, expect, bytes) in [
        ("hello-1.0.0.tgz", Expect::Sha512(vec![0; 64]), &tgz),
        ("v2/acme/blobs/x", Expect::Sha256("00".repeat(32)), &blob),
    ] {
        w.stub.queue([
            Reply::parts(bytes, 50_000, Duration::from_millis(10)),
            Reply::parts(bytes, 50_000, Duration::from_millis(10)),
        ]);
        let mut want = file(path);
        want.expect = Some(expect);
        let followers = join_all((0..3).map(|_| w.ask(want.clone()))).await;
        for got in join_all(followers.into_iter().map(|a| all(stream(a)))).await {
            let e = got.expect_err("a clean end");
            // It says why, for the log of who served it.
            let why = Broken::of(&e).unwrap_or_else(|| panic!("{path}: {e}"));
            assert!(
                matches!(why, Fault::Upstream(Failure::Digest, _)),
                "{path}: {why:?}"
            );
        }
        w.settle().await;
        assert!(w.fake.get(1, path).is_none());
        // Asked again: fetched again.
        let gets = w.stub.gets();
        assert!(all(stream(w.ask(want).await)).await.is_err());
        assert_eq!(w.stub.gets(), gets + 1);
    }
    // Of its digest: kept.
    for (path, expect, bytes) in [
        ("hello-1.0.1.tgz", Expect::Sha512(right), &tgz),
        ("v2/acme/blobs/y", Expect::Sha256(blob_sha), &blob),
    ] {
        w.stub
            .queue([Reply::parts(bytes, 50_000, Duration::from_millis(10))]);
        let mut want = file(path);
        want.expect = Some(expect);
        assert_eq!(&w.body_of(w.ask(want).await).await, bytes);
        w.settle().await;
        assert!(w.fake.get(1, path).is_some());
    }
    w.assert_empty();
}

/// C15: a miss is ordered as any answer: a 404 sent before a 200 that
/// is kept first does not replace it.
#[tokio::test(start_paused = true)]
async fn fetch_c15_a_miss_is_ordered_as_any_answer() {
    let w = Arc::new(world());
    w.stub.queue([Reply::new(404), Reply::ok(b"hello")]);
    let gate = w.fake.hold("hello");
    let w2 = w.clone();
    let a = tokio::spawn(async move { w2.ask(meta("hello")).await });
    gate.reached().await;
    tokio::time::advance(WHOLE + Duration::from_secs(1)).await;
    failed(a.await.unwrap());
    assert_eq!(w.bytes(&fresh_row(w.ask(meta("hello")).await)), b"hello");
    gate.open();
    logged(&w.fake, 2).await;
    let log = w.fake.log();
    assert_eq!((log[0].2, log[1].2), (Kept::Kept, Kept::Newer), "{log:?}");
    assert_eq!(w.fake.get(1, "hello").unwrap().row.kind, CacheKind::Meta);
    // A 404 alone is kept as a miss, and answered from it.
    w.stub.queue([Reply::new(404)]);
    assert!(matches!(w.ask(meta("acme")).await, Answer::Missing));
    assert_eq!(w.fake.get(1, "acme").unwrap().row.kind, CacheKind::Miss);
    assert!(matches!(w.ask(meta("acme")).await, Answer::Missing));
    assert_eq!(w.stub.gets(), 3);
}

/// D16: a pinned file or document the upstream no longer has (a 404,
/// a 410) stays: answered, and renewed as a miss would be kept (not
/// asked for again until its time is over), never replaced by a miss;
/// a HEAD of it too. One not pinned becomes a miss, and a pin that came
/// while the 404 was on its way keeps the miss from replacing the row.
#[tokio::test(start_paused = true)]
async fn fetch_d16_a_pinned_row_stays_where_the_upstream_has_nothing() {
    let w = Arc::new(world());
    let pin = |path: &str| {
        let mut rows = w.fake.rows.lock().unwrap();
        rows.get_mut(&(1, path.to_string())).unwrap().row.pinned = true;
    };
    // A file server's file, asked for again after a minute.
    let renewable = |path: &str| {
        let mut want = file(path);
        want.renewable = true;
        want.ttl = 60;
        want
    };
    let old = w.now() - 3600;
    w.fake.put(1, "img.iso", CacheKind::File, b"image", old, 1);
    pin("img.iso");
    w.stub.queue([Reply::new(404)]);
    assert_eq!(
        w.bytes(&fresh_row(w.ask(renewable("img.iso")).await)),
        b"image"
    );
    let kept = w.fake.get(1, "img.iso").unwrap().row;
    assert_eq!((kept.kind, kept.pinned), (CacheKind::File, true));
    assert!(kept.fetched > old, "{kept:?}");
    let again = w.ask(renewable("img.iso")).await;
    assert_eq!(w.bytes(&fresh_row(again)), b"image");
    assert_eq!(w.stub.gets(), 1);
    // A pinned document (an image's tag) the upstream says is gone.
    w.fake.put(1, "tag", CacheKind::Meta, b"manifest", old, 2);
    pin("tag");
    w.stub.queue([Reply::new(410)]);
    assert_eq!(w.bytes(&fresh_row(w.ask(meta("tag")).await)), b"manifest");
    assert_eq!(w.fake.get(1, "tag").unwrap().row.kind, CacheKind::Meta);
    // A HEAD of a pinned file.
    w.fake.put(1, "head.iso", CacheKind::File, b"head", old, 3);
    pin("head.iso");
    w.stub.queue([Reply::new(404)]);
    let mut head = renewable("head.iso");
    head.key = Key::head(1, 0, "head.iso");
    assert_eq!(w.bytes(&fresh_row(w.ask(head).await)), b"head");
    // Not pinned: a miss.
    w.fake.put(1, "old.iso", CacheKind::File, b"old", old, 4);
    w.stub.queue([Reply::new(404)]);
    assert!(matches!(w.ask(renewable("old.iso")).await, Answer::Missing));
    assert_eq!(w.fake.get(1, "old.iso").unwrap().row.kind, CacheKind::Miss);
    // Pinned while the 404 is on its way: the miss is not kept, and
    // the pinned file is answered.
    w.fake.put(1, "new.iso", CacheKind::File, b"new", old, 5);
    w.stub.queue([Reply::new(404)]);
    let gate = w.fake.hold("new.iso");
    let w2 = w.clone();
    let a = tokio::spawn(async move { w2.ask(renewable("new.iso")).await });
    gate.reached().await;
    pin("new.iso");
    gate.open();
    assert_eq!(w.bytes(&fresh_row(a.await.unwrap())), b"new");
    assert_eq!(w.fake.log().last().unwrap().2, Kept::Newer);
    let kept = w.fake.get(1, "new.iso").unwrap().row;
    assert_eq!((kept.kind, kept.pinned), (CacheKind::File, true));
    w.settle().await;
    w.assert_empty();
}

/// C16: a transient error keeps nothing: a 503 or a reset answers what
/// is kept, else fails.
#[tokio::test(start_paused = true)]
async fn fetch_c16_a_transient_error_keeps_nothing() {
    let w = world();
    w.fake
        .put(1, "hello", CacheKind::Meta, b"x", w.now() - 3600, 1);
    let reset = || Reply::fail(UpError::Unreachable("connection reset".into()));
    w.stub.queue([
        Reply::new(503),
        reset(),
        Reply::new(503),
        reset(),
        Reply::new(200)
            .len(10)
            .part(b"hello")
            .then(Part::Wait(Duration::from_millis(10)))
            .then(Part::Fail(UpError::Cut("reset after 5 bytes".into()))),
    ]);
    assert_eq!(w.bytes(&stale_row(w.ask(meta("hello")).await)), b"x");
    assert_eq!(w.bytes(&stale_row(w.ask(meta("hello")).await)), b"x");
    assert_eq!(
        failed(w.ask(meta("acme")).await),
        Fault::Upstream(
            Failure::Answered(503),
            "the upstream answered 503 Service Unavailable for http://127.0.0.1:9/acme".into()
        )
    );
    let f = failed(w.ask(meta("acme")).await);
    assert!(
        matches!(f, Fault::Upstream(Failure::Unanswered, _)),
        "{f:?}"
    );
    assert!(all(stream(w.ask(file("acme.tgz")).await)).await.is_err());
    w.settle().await;
    assert!(w.fake.get(1, "acme").is_none());
    assert!(w.fake.get(1, "acme.tgz").is_none());
    assert_eq!(w.fake.get(1, "hello").unwrap().seq, 1);
    w.assert_empty();
}

/// C17: a range of a file not kept is answered from the growing file,
/// once its bytes are there; still one GET.
#[tokio::test(start_paused = true)]
async fn fetch_c17_a_ranged_miss_is_answered_from_the_growing_file() {
    let w = world();
    let head = body(4096);
    w.stub.queue([Reply::new(200)
        .len(1 << 30)
        .part(&head[..2048])
        .part(&head[2048..])
        .then(Part::Hang)]);
    let f = stream(w.ask(file("big.iso")).await);
    assert_eq!(f.len, Some(1 << 30));
    let part = read(f.range(0, Some(1023))).await.unwrap();
    assert_eq!(part, head[..1024]);
    let again = stream(w.ask(file("big.iso")).await);
    let part = read(again.range(1000, Some(2047))).await.unwrap();
    assert_eq!(part, head[1000..2048]);
    assert_eq!(w.stub.gets(), 1);
    w.c.forget_repo(1);
    w.settle().await;
    w.assert_empty();
}

/// What a follower may read of a file as it comes: all there is, but
/// what would end it before it is kept. Of a file no digest is expected
/// of, every byte the upstream sent while it stalls; of one whose
/// digest is expected, none until the end; the chunk that completes
/// the length the upstream said, once the file is kept.
#[tokio::test(start_paused = true)]
async fn files_fetch_a_follower_reads_all_but_what_would_end_the_file() {
    let w = world();
    let b = body(4096);
    let stalls = || Reply::new(200).len(4096).part(&b[..2048]).then(Part::Hang);
    w.stub.queue([stalls(), stalls()]);
    let f = stream(w.ask(file("a.bin")).await);
    assert_eq!(read(f.range(0, Some(2047))).await.unwrap(), b[..2048]);
    let mut want = file("a.tgz");
    want.expect = Some(Expect::Sha512(vec![0; 64]));
    let f = stream(w.ask(want).await);
    let early = tokio::time::timeout(Duration::from_secs(1), read(f.range(0, Some(0))));
    assert!(early.await.is_err(), "read before its digest was checked");
    w.c.forget_repo(1);
    w.settle().await;
    // The last of its length: read once kept.
    w.stub.queue([Reply::new(200)
        .len(4096)
        .part(&b[..2048])
        .then(Part::Wait(Duration::from_millis(10)))
        .part(&b[2048..])]);
    let f = stream(w.ask(file("b.bin")).await);
    let mut s = f.body();
    let mut got = Vec::new();
    while let Some(c) = s.next().await {
        got.extend_from_slice(&c.unwrap());
        let kept = w.fake.get(1, "b.bin").is_some();
        assert_eq!(kept, got.len() == 4096, "{} bytes read", got.len());
    }
    assert_eq!(got, b);
    w.settle().await;
    w.assert_empty();
}

/// A range ends once its bytes are in: one that ends before the chunk
/// held back ends cleanly while the file is still fetched, before its
/// digest is checked, though the file then turns out not of it; a
/// follower of the whole file gets an error, and nothing is kept.
#[tokio::test(start_paused = true)]
async fn fetch_a_range_ends_before_the_digest_is_checked() {
    let w = world();
    let b = body(3 * 1024);
    let mut want = file("hello.tgz");
    want.expect = Some(Expect::Sha512(vec![0; 64]));
    w.stub
        .queue([Reply::parts(&b, 1024, Duration::from_secs(1))]);
    let whole = stream(w.ask(want.clone()).await);
    let part = stream(w.ask(want).await);
    assert_eq!(read(part.range(0, Some(1023))).await.unwrap(), b[..1024]);
    assert_eq!(w.c.census().flights, 1, "the fetch ended first");
    let e = all(whole).await.expect_err("a clean end");
    let why = Broken::of(&e).expect("why");
    assert!(
        matches!(why, Fault::Upstream(Failure::Digest, _)),
        "{why:?}"
    );
    assert_eq!(w.stub.gets(), 1);
    w.settle().await;
    assert!(w.fake.get(1, "hello.tgz").is_none());
    w.assert_empty();
}

/// A file whose digest is expected (an OCI blob) is sent to the end by
/// a follower that sends it on ([`Ends::Checked`]) once it is all there
/// and of its digest, before it is stored and kept: a slow commit does
/// not leave its client waiting for its last bytes. A follower that
/// serves it from the store after ([`Ends::Stored`]) ends once it is
/// kept. One not of its digest still ends both in an error, short of
/// its last chunk, and nothing is kept.
#[tokio::test(start_paused = true)]
async fn fetch_a_checked_file_ends_before_it_is_kept() {
    let w = world();
    let blob = body(150_000);
    let path = "v2/acme/blobs/x";
    let mut want = file(path);
    want.expect = Some(Expect::Sha256(Digest::of(&blob).hex()));
    w.stub
        .queue([Reply::parts(&blob, 50_000, Duration::from_millis(10))]);
    let gate = w.fake.hold(path);
    let sent = stream(w.c.lookup_as(w.have(want.clone()), Ends::Checked).await);
    let stored = tokio::spawn(all(stream(w.ask(want.clone()).await)));
    // Read whole while its commit cannot end.
    assert_eq!(all(sent).await.unwrap(), blob);
    gate.reached().await;
    assert!(w.fake.get(1, path).is_none(), "kept before its commit");
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(!stored.is_finished(), "a follower of the store ended first");
    // Another that comes meanwhile follows the same fetch to its end.
    let late = stream(w.c.lookup_as(w.have(want.clone()), Ends::Checked).await);
    assert_eq!(all(late).await.unwrap(), blob);
    gate.open();
    assert_eq!(stored.await.unwrap().unwrap(), blob);
    w.settle().await;
    assert!(w.fake.get(1, path).is_some());
    assert_eq!(w.stub.gets(), 1);

    // Not of its digest: cut before its last chunk, though it is sent on.
    let path = "v2/acme/blobs/y";
    let mut want = file(path);
    want.expect = Some(Expect::Sha256(Digest::of(b"hello").hex()));
    w.stub
        .queue([Reply::parts(&blob, 50_000, Duration::from_millis(10))]);
    let sent = stream(w.c.lookup_as(w.have(want.clone()), Ends::Checked).await);
    let mut s = sent.body();
    let mut got = 0;
    let e = loop {
        match s.next().await.expect("an error, not a clean end") {
            Ok(c) => got += c.len(),
            Err(e) => break e,
        }
    };
    assert!(got < blob.len(), "{got} bytes");
    let why = Broken::of(&e).expect("why");
    assert!(
        matches!(why, Fault::Upstream(Failure::Digest, _)),
        "{why:?}"
    );
    w.settle().await;
    assert!(w.fake.get(1, path).is_none());
    w.assert_empty();
}

/// A file checked whole whose store or commit then fails: a follower
/// that sent it on had it whole, one that would serve it from the
/// store gets the server's failure; nothing is kept, and the next
/// request fetches it again.
#[tokio::test(start_paused = true)]
async fn fetch_a_checked_file_not_kept_was_sent_whole() {
    let w = world();
    let blob = body(150_000);
    let path = "v2/acme/blobs/z";
    let mut want = file(path);
    want.expect = Some(Expect::Sha256(Digest::of(&blob).hex()));
    w.fake.fails.lock().unwrap().push(path.to_string());
    w.stub
        .queue([Reply::parts(&blob, 50_000, Duration::from_millis(10))]);
    let sent = stream(w.c.lookup_as(w.have(want.clone()), Ends::Checked).await);
    let stored = stream(w.ask(want.clone()).await);
    let (sent, stored) = tokio::join!(all(sent), all(stored));
    assert_eq!(sent.unwrap(), blob);
    let e = stored.expect_err("a clean end");
    assert!(matches!(Broken::of(&e), Some(Fault::Here(_))), "{e}");
    w.settle().await;
    assert!(w.fake.get(1, path).is_none());
    w.fake.fails.lock().unwrap().clear();
    w.stub.queue([Reply::ok(&blob)]);
    assert_eq!(w.body_of(w.ask(want).await).await, blob);
    assert_eq!(w.stub.gets(), 2);
    w.settle().await;
    w.assert_empty();
}

/// Files checked whole and being stored that no request follows any
/// more (their followers sent them on and left) are neither counted
/// as fetches left to go on nor stopped past that cap: each is kept.
#[tokio::test(start_paused = true)]
async fn fetch_checked_files_left_are_kept_past_the_cap() {
    let w = world();
    let n = DETACHED_PER_REPO + 2;
    let blobs: Vec<Vec<u8>> = (0..n).map(|i| body(10_000 + i)).collect();
    let mut gates = Vec::new();
    for (i, b) in blobs.iter().enumerate() {
        let path = format!("v2/acme/blobs/{i}");
        let mut want = file(&path);
        want.expect = Some(Expect::Sha256(Digest::of(b).hex()));
        w.stub.queue([Reply::ok(b)]);
        let gate = w.fake.hold(&path);
        let sent = stream(w.c.lookup_as(w.have(want), Ends::Checked).await);
        assert_eq!(&all(sent).await.unwrap(), b);
        gates.push(gate);
    }
    // Each still being stored.
    let census = w.c.census();
    assert_eq!((census.flights, census.detached), (n, 0));
    drop(gates);
    w.settle().await;
    for i in 0..n {
        let path = format!("v2/acme/blobs/{i}");
        assert!(w.fake.get(1, &path).is_some(), "{path} not kept");
    }
    w.assert_empty();
}

/// C18: an OCI tag and its digest's row are kept in one commit, and a
/// digest's row is never replaced by other bytes.
#[tokio::test(start_paused = true)]
async fn fetch_c18_a_tag_and_its_digest_commit_together() {
    let w = world();
    let manifest = br#"{"schemaVersion":2}"#;
    let sha = Digest::of(manifest);
    let tag = |path: &str| {
        let mut m = stale(path);
        m.also = vec![Derived {
            prefix: "acme/hello/manifests/".into(),
            kind: CacheKind::File,
        }];
        m
    };
    w.stub.queue([Reply::ok(manifest)]);
    let row = fresh_row(w.ask(tag("acme/hello/manifests/latest")).await);
    let by_digest = format!("acme/hello/manifests/sha256:{}", sha.hex());
    let d = w.fake.get(1, &by_digest).unwrap();
    assert_eq!((d.row.sha256, d.row.kind), (row.sha256, CacheKind::File));
    assert_eq!(w.fake.log().len(), 1, "one commit");
    // Another tag of the same bytes: the digest's row is left as it is.
    w.stub.queue([Reply::ok(manifest)]);
    fresh_row(w.ask(tag("acme/hello/manifests/1.0.0")).await);
    assert_eq!(w.fake.get(1, &by_digest).unwrap().seq, d.seq);
    // A tag's commit refused keeps neither.
    let other = br#"{"schemaVersion":2,"x":1}"#;
    w.fake.put(
        1,
        "acme/hello/manifests/edge",
        CacheKind::Meta,
        b"{}",
        0,
        i64::MAX / 2,
    );
    w.stub.queue([Reply::ok(other)]);
    w.ask(tag("acme/hello/manifests/edge")).await;
    assert_eq!(w.fake.log().last().unwrap().2, Kept::Newer);
    let other_digest = format!("acme/hello/manifests/sha256:{}", Digest::of(other).hex());
    assert!(w.fake.get(1, &other_digest).is_none());
}

/// C19: a group's probe of a member shares the flight of a client's
/// request for the same document.
#[tokio::test(start_paused = true)]
async fn fetch_c19_a_group_probe_shares_the_clients_flight() {
    let w = world();
    w.stub
        .queue([Reply::ok(b"{}").after(Duration::from_millis(500))]);
    let mut probe = meta("hello");
    probe.name = "hello".into();
    let (a, b) = tokio::join!(w.ask(probe), w.ask(meta("hello")));
    assert_eq!(fresh_row(a).sha256, fresh_row(b).sha256);
    assert_eq!(w.stub.gets(), 1);
}

/// C20: a prefetch shares the flight of a client's request for the
/// same file, and keeps it though it reads none of it.
#[tokio::test(start_paused = true)]
async fn fetch_c20_a_prefetch_shares_the_flight() {
    let w = world();
    let tgz = body(500_000);
    w.stub
        .queue([Reply::parts(&tgz, 50_000, Duration::from_millis(20))]);
    let client = stream(w.ask(file("hello-1.0.0.tgz")).await);
    let prefetch = w.ask(file("hello-1.0.0.tgz")).await;
    drop(prefetch);
    assert_eq!(all(client).await.unwrap(), tgz);
    w.settle().await;
    assert!(w.fake.get(1, "hello-1.0.0.tgz").is_some());
    assert_eq!(w.stub.gets(), 1);
    w.assert_empty();
}

/// C21: what needs no upstream starts no flight: a file kept, a fresh
/// document, a fresh miss, what is kept while the proxy is quiet, a
/// request of a generation its upstream left. (A name the proxy
/// excludes is its own check, before it asks.)
#[tokio::test(start_paused = true)]
async fn fetch_c21_what_needs_no_upstream_starts_no_flight() {
    let w = world();
    let now = w.now();
    w.fake
        .put(1, "hello.tgz", CacheKind::File, b"t", now - 86_400, 1);
    w.fake.put(1, "hello", CacheKind::Meta, b"m", now, 2);
    w.fake.put(1, "gone", CacheKind::Miss, b"", now, 3);
    w.fake.put(1, "acme", CacheKind::Meta, b"a", now - 3600, 4);
    fresh_row(w.ask(file("hello.tgz")).await);
    fresh_row(w.ask(meta("hello")).await);
    assert!(matches!(w.ask(meta("gone")).await, Answer::Missing));
    w.c.inner.set_quiet(1, 0);
    stale_row(w.ask(meta("acme")).await);
    w.c.abort_repo(1, 1);
    assert_eq!(failed(w.ask(meta("other")).await), changed());
    assert!(w.stub.asked().is_empty());
    assert_eq!(w.c.census(), Census::default());
}

/// C22: no gap between a flight ending and its row being read: a
/// request that read nothing kept before it was kept, and looks after
/// the flight left, reads again and asks nothing.
#[tokio::test(start_paused = true)]
async fn fetch_c22_no_gap_between_a_flight_ending_and_its_row() {
    let w = Arc::new(world());
    w.stub.queue([Reply::ok(b"hello")]);
    let gate = w.fake.hold_read("hello");
    let w2 = w.clone();
    let late = tokio::spawn(async move { w2.c.lookup(meta("hello")).await });
    gate.reached().await;
    // Meanwhile another fetches and keeps it, its flight gone.
    assert_eq!(w.bytes(&fresh_row(w.ask(meta("hello")).await)), b"hello");
    assert_eq!(w.c.census().flights, 0);
    gate.open();
    assert_eq!(w.bytes(&fresh_row(late.await.unwrap())), b"hello");
    assert_eq!(w.stub.gets(), 1);
}

/// C23: flights never leak: after a thousand requests, some left at
/// once, some half read, of answers kept, missing, failed, cut and
/// slow, nothing is held.
#[tokio::test(start_paused = true)]
async fn fetch_c23_flights_never_leak() {
    let w = world();
    let n = Arc::new(AtomicUsize::new(0));
    let n2 = n.clone();
    w.stub.script(move |_| {
        let i = n2.fetch_add(1, Ordering::SeqCst);
        let b = body(30_000 + i % 7);
        match i % 6 {
            0 => Reply::parts(&b, 10_000, Duration::from_millis(5)),
            1 => Reply::new(404),
            2 => Reply::new(503),
            3 => Reply::new(200)
                .len(b.len() as u64)
                .part(&b[..10_000])
                .then(Part::Fail(UpError::Cut("reset".into()))),
            4 => Reply::parts(&b, 10_000, Duration::from_secs(2)).after(Duration::from_secs(1)),
            _ => Reply::fail(UpError::Unreachable("connection refused".into())),
        }
    });
    for batch in 0..20 {
        let asks = (0..50).map(|j| {
            let i = batch * 50 + j;
            let path = format!("p{}", i % 20);
            let mut want = if i % 2 == 0 {
                file(&path)
            } else {
                stale(&path)
            };
            want.renewable = i % 4 == 0;
            let w = &w;
            async move {
                match (w.ask(want).await, i % 3) {
                    (Answer::Stream(f), 1) => {
                        let _ = all(f).await;
                    }
                    (Answer::Stream(f), 2) => {
                        let _ = f.body().next().await;
                    }
                    _ => {}
                }
            }
        });
        join_all(asks).await;
    }
    assert!(n.load(Ordering::SeqCst) > 100);
    w.settle().await;
    tokio::time::sleep(QUIET * 2).await;
    w.assert_empty();
}

/// C24: seqs only go forward, across a restart with the clock set back
/// an hour: the next is after the last kept.
#[tokio::test(start_paused = true)]
async fn fetch_c24_seqs_go_forward_across_a_restart() {
    let w = world();
    w.stub.queue([Reply::ok(b"a"), Reply::ok(b"b")]);
    w.ask(meta("hello")).await;
    let s = w.fake.get(1, "hello").unwrap().seq;
    // Old, though the clock goes back.
    w.fake
        .rows
        .lock()
        .unwrap()
        .get_mut(&(1, "hello".to_string()))
        .unwrap()
        .row
        .fetched = 0;
    let clock = Paused::new();
    clock.set_back(Duration::from_secs(3600));
    let again = Coordinator::with(w.fake.clone(), clock).unwrap();
    fresh_row(again.lookup(w.have(stale("hello"))).await);
    let next = w.fake.get(1, "hello").unwrap().seq;
    assert_eq!(next, s + 1);
}

/// C25: a server that stops keeps nothing half done: its followers get
/// an error, not a clean end, and no spool is left.
#[tokio::test(start_paused = true)]
async fn fetch_c25_shutdown_keeps_nothing_half_done() {
    let w = world();
    w.stub
        .queue([Reply::new(200).len(10).part(b"hello").then(Part::Hang)]);
    let f = stream(w.ask(file("hello.bin")).await);
    let reading = tokio::spawn(all(f));
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(w.fake.spools(), 1);
    w.c.shutdown().await;
    assert!(reading.await.unwrap().is_err());
    assert!(w.fake.get(1, "hello.bin").is_none());
    assert_eq!(w.fake.spools(), 0);
    // Nothing starts after.
    assert_eq!(failed(w.ask(file("acme.bin")).await), stopping());
    assert_eq!(w.stub.gets(), 1);
}

/// C26: file flights no request follows: eight of a proxy go on, the
/// ninth is aborted; one joined again is not counted, and is the one
/// aborted if it is left again over the cap; sixty-four in all.
#[tokio::test(start_paused = true)]
async fn fetch_c26_detached_flights_are_capped() {
    let w = world();
    let b = body(2048);
    w.stub.script(move |_| {
        Reply::new(200)
            .len(2048)
            .part(&b[..1024])
            .then(Part::Wait(Duration::from_secs(10)))
            .part(&b[1024..])
    });
    for i in 0..8 {
        drop(w.ask(file(&format!("f{i}"))).await);
    }
    assert_eq!(w.c.census().detached, 8);
    let f0 = w.ask(file("f0")).await;
    assert_eq!(w.c.census().detached, 7);
    drop(w.ask(file("f8")).await);
    assert_eq!(w.c.census().detached, 8);
    // f0 left again: over the cap, it is the one aborted.
    drop(f0);
    assert_eq!(w.c.census().flights, 8);
    w.settle().await;
    for i in 1..9 {
        assert!(w.fake.get(1, &format!("f{i}")).is_some(), "f{i}");
    }
    assert!(w.fake.get(1, "f0").is_none());
    w.assert_empty();

    // In all: eight proxies' eight, then a ninth proxy's one (each its
    // own upstream).
    let of = |repo: i64, path: &str| {
        let mut want = file(path);
        want.key.repo = repo;
        want.from = url(&format!("http://127.0.0.1:{}/{path}", 9000 + repo));
        want
    };
    for repo in 1..=8 {
        for i in 0..8 {
            drop(w.ask(of(repo, &format!("g{i}"))).await);
        }
    }
    assert_eq!(w.c.census().detached, 64);
    drop(w.ask(of(9, "g0")).await);
    assert_eq!(w.c.census().detached, 64);
    assert_eq!(w.c.census().flights, 64);
    w.settle().await;
    assert!(w.fake.get(9, "g0").is_none());
    assert!(w.fake.get(8, "g7").is_some());
    w.assert_empty();
}

/// C27: a HEAD of a file not kept asks the upstream's HEAD alone: what
/// it says of the file, no body, nothing kept.
#[tokio::test(start_paused = true)]
async fn fetch_c27_a_cold_head_fetches_no_body() {
    let w = world();
    w.stub.queue([
        Reply::new(200)
            .len(1234)
            .header(header::CONTENT_TYPE, "application/gzip")
            .header(header::LAST_MODIFIED, "Tue, 01 Dec 2026 00:00:00 GMT"),
        Reply::new(404),
    ]);
    let mut head = file("hello-1.0.0.tgz");
    head.key = Key::head(1, 0, "hello-1.0.0.tgz");
    let f = stream(w.ask(head.clone()).await);
    assert_eq!(f.len, Some(1234));
    assert_eq!(f.content_type, "application/gzip");
    assert_eq!(f.last_modified, "Tue, 01 Dec 2026 00:00:00 GMT");
    assert!(all(f).await.unwrap().is_empty());
    head.key = Key::head(1, 0, "acme-1.0.0.tgz");
    assert!(matches!(w.ask(head).await, Answer::Missing));
    let asked = w.stub.asked();
    assert!(asked.iter().all(|r| r.verb == Verb::Head));
    assert_eq!(asked.len(), 2);
    assert!(w.fake.get(1, "hello-1.0.0.tgz").is_none());
    assert!(w.fake.get(1, "acme-1.0.0.tgz").is_none());
    assert!(w.fake.log().is_empty());
    w.assert_empty();
}

/// C28: every hop passes the egress rules: a URL is asked only through
/// what the backend made for the proxy and generation (once each); one
/// it refuses, or one it cannot make, fails and keeps nothing.
#[tokio::test(start_paused = true)]
async fn fetch_c28_every_hop_passes_the_egress() {
    let w = world();
    w.stub
        .queue([Reply::ok(b"a"), Reply::ok(b"b"), Reply::ok(b"c")]);
    w.ask(meta("a")).await;
    w.ask(meta("b")).await;
    assert_eq!(*w.fake.made.lock().unwrap(), [(1, 0)]);
    // Refused.
    w.fake.deny.lock().unwrap().push("http://10.0.0.1".into());
    w.fake.bump(1);
    w.c.abort_repo(1, 1);
    let mut m = meta("c");
    m.key.generation = 1;
    m.from = url("http://10.0.0.1/c");
    let f = failed(w.ask(m).await);
    assert!(matches!(f, Fault::Upstream(Failure::Nowhere, _)), "{f:?}");
    assert!(w.fake.get(1, "c").is_none());
    assert_eq!(w.stub.gets(), 2);
    assert_eq!(*w.fake.made.lock().unwrap(), [(1, 0), (1, 1)]);
    // Not made: asked again next time.
    w.fake.unmade.lock().unwrap().push(2);
    let mut m = meta("d");
    m.key.repo = 2;
    for _ in 0..2 {
        let f = failed(w.ask(m.clone()).await);
        assert!(matches!(f, Fault::Upstream(Failure::Nowhere, _)), "{f:?}");
    }
    assert_eq!(
        *w.fake.made.lock().unwrap(),
        [(1, 0), (1, 1), (2, 0), (2, 0)]
    );
    // A Via upstream is asked itself, by the path.
    let mut v = meta("acme/hello/manifests/latest");
    v.key.generation = 1;
    v.from = fetch::From::Via(w.stub.clone());
    assert_eq!(w.bytes(&fresh_row(w.ask(v).await)), b"c");
    assert_eq!(w.stub.asked()[2].url, "acme/hello/manifests/latest");
    assert_eq!(w.c.census().clients, 1);
}

/// A side fetch is asked once for all who ask meanwhile, kept nowhere,
/// and held to its limit.
#[tokio::test(start_paused = true)]
async fn fetch_side_is_asked_once_and_kept_nowhere() {
    let w = world();
    let sha1 = "a".repeat(40);
    w.stub.queue([
        Reply::ok(sha1.as_bytes()).after(Duration::from_millis(100)),
        Reply::new(404),
        Reply::ok(&body(5000)),
        Reply::new(200).part(&body(3000)).part(&body(3000)),
    ]);
    let key = |p: &str| Key::get(1, 0, p);
    let (a, b) = tokio::join!(
        w.c.side(key("hello.jar.sha1"), at("hello.jar.sha1"), None, 4096),
        w.c.side(key("hello.jar.sha1"), at("hello.jar.sha1"), None, 4096)
    );
    assert_eq!(a.unwrap().unwrap(), sha1.as_bytes());
    assert_eq!(b.unwrap().unwrap(), sha1.as_bytes());
    assert_eq!(w.stub.gets(), 1);
    let none =
        w.c.side(key("acme.jar.sha1"), at("acme.jar.sha1"), None, 4096)
            .await;
    assert_eq!(none.unwrap(), None);
    for p in ["big", "bigger"] {
        let f = w.c.side(key(p), at(p), None, 4096).await.unwrap_err();
        assert!(matches!(f, Fault::Upstream(Failure::Unusable, _)), "{f:?}");
    }
    assert!(w.fake.log().is_empty());
    w.c.abort_repo(1, 1);
    let old =
        w.c.side(key("hello.jar.sha1"), at("hello.jar.sha1"), None, 4096)
            .await;
    assert_eq!(old.unwrap_err(), changed());
    w.assert_empty();
}

/// A side fetch is held in memory: a few MiB at most, whatever it is
/// asked for (a fallback's project page asked with a document's limit).
/// A length said over that reads none of it; a body that goes past it
/// is cut there.
#[tokio::test(start_paused = true)]
async fn fetch_side_is_held_to_a_few_mib() {
    let w = world();
    let most = SIDE_MAX as usize;
    let mut chunked = Reply::new(200);
    for _ in 0..5 {
        chunked = chunked.part(&body(most / 4));
    }
    w.stub.queue([
        Reply::ok(&body(most)),
        Reply::new(200).len(SIDE_MAX + 1).then(Part::Hang),
        chunked,
    ]);
    let ask = |p: &str| w.c.side(Key::get(1, 0, p), at(p), None, MAX_META);
    assert_eq!(ask("whole").await.unwrap().unwrap().len(), most);
    let read = || w.stub.counts.read.load(Ordering::SeqCst);
    assert_eq!(read(), SIDE_MAX);
    for p in ["said", "chunked"] {
        let f = ask(p).await.unwrap_err();
        assert!(matches!(f, Fault::Upstream(Failure::Unusable, _)), "{f:?}");
    }
    // None of the one said too long; of the other, up to its part that
    // went past.
    assert_eq!(read(), SIDE_MAX + SIDE_MAX + SIDE_MAX / 4);
    assert!(w.fake.log().is_empty());
    w.assert_empty();
}

/// An upstream origin is asked by so many flights at once at most; the
/// next waits for one of them.
#[tokio::test(start_paused = true)]
async fn fetch_one_origin_is_asked_so_many_at_a_time() {
    let w = world();
    w.stub
        .script(|_| Reply::ok(b"x").after(Duration::from_secs(10)));
    let asks = join_all((0..=PER_ORIGIN).map(|i| w.ask(meta(&format!("p{i}")))));
    let watch = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(w.stub.asked().len(), PER_ORIGIN);
        assert_eq!(w.c.census().origins, 1);
    };
    let (answers, ()) = tokio::join!(asks, watch);
    assert!(answers.into_iter().all(|a| matches!(a, Answer::Fresh(_))));
    assert_eq!(w.stub.asked().len(), PER_ORIGIN + 1);
    w.assert_empty();
}

/// A file server's directory asked without its slash, answered from
/// elsewhere, is the client's to follow, and is not kept.
#[tokio::test(start_paused = true)]
async fn fetch_a_listing_answered_elsewhere_is_moved() {
    let w = world();
    w.stub
        .queue([Reply::ok(b"<html>").from("http://127.0.0.1:9/pub/")]);
    let mut m = meta("pub");
    m.moves = true;
    match w.ask(m).await {
        Answer::Moved(to) => assert_eq!(to, "http://127.0.0.1:9/pub/"),
        a => panic!("{a:?}"),
    }
    assert!(w.fake.log().is_empty());
    w.assert_empty();
}

/// A file's flight waits a minute for its headers, and a minute for
/// each part of its body, with no cap on the whole: a slow file that
/// keeps coming is kept, one that stops is not, its follower given an
/// error.
#[tokio::test(start_paused = true)]
async fn fetch_a_files_flight_waits_a_minute_for_headers_and_each_part() {
    let w = world();
    let b = body(5 * 1024);
    let mut slow = Reply::new(200).len(b.len() as u64);
    for (i, c) in b.chunks(1024).enumerate() {
        if i > 0 {
            slow = slow.then(Part::Wait(IDLE - Duration::from_secs(10)));
        }
        slow = slow.part(c);
    }
    w.stub.queue([
        Reply::ok(b"x").after(HEADERS + Duration::from_secs(10)),
        Reply::new(200)
            .len(2048)
            .part(&b[..1024])
            .then(Part::Wait(IDLE + Duration::from_secs(10)))
            .part(&b[1024..2048]),
        slow,
    ]);
    let t = Instant::now();
    let f = failed(w.ask(file("late.bin")).await);
    assert!(
        matches!(f, Fault::Upstream(Failure::Unanswered, _)),
        "{f:?}"
    );
    assert_eq!(t.elapsed(), HEADERS);
    let t = Instant::now();
    assert!(all(stream(w.ask(file("idle.bin")).await)).await.is_err());
    assert_eq!(t.elapsed(), IDLE);
    let t = Instant::now();
    assert_eq!(all(stream(w.ask(file("slow.bin")).await)).await.unwrap(), b);
    assert!(t.elapsed() > 3 * IDLE);
    w.settle().await;
    assert!(w.fake.get(1, "late.bin").is_none());
    assert!(w.fake.get(1, "idle.bin").is_none());
    assert!(w.fake.get(1, "slow.bin").is_some());
    w.assert_empty();
}

/// A document that may be as large as a file (a maven SNAPSHOT's file,
/// asked for again once old) is waited for as a file is: a minute for
/// each part, with no cap on the whole. A slow one that keeps coming
/// for longer than a document's minute is kept, cold or renewed (then
/// what is kept is served meanwhile, and the flight goes on detached as
/// a file's); one that stops is given up a minute after its last part,
/// and nothing is kept.
#[tokio::test(start_paused = true)]
async fn fetch_snapshot_slow_a_document_as_large_as_a_file_has_no_cap() {
    let w = world();
    let jar = "org/acme/up/1.0-SNAPSHOT/up-1.0-SNAPSHOT.jar";
    let snapshot = |path: &str| {
        let mut m = meta(path);
        m.limit = pkgpod_proto::rules::MAX_FILE;
        m
    };
    assert!(uncapped(&snapshot(jar)));
    assert!(!uncapped(&meta(jar)));
    let gap = IDLE - Duration::from_secs(10);
    let b = body(5 * 1024);
    w.stub.queue([Reply::parts(&b, 1024, gap)]);
    let t = Instant::now();
    let row = fresh_row(w.ask(snapshot(jar)).await);
    assert_eq!(t.elapsed(), 4 * gap);
    assert!(t.elapsed() > WHOLE);
    assert_eq!((row.kind, w.bytes(&row)), (CacheKind::Meta, b.clone()));

    // One that stops.
    let stops = "org/acme/up/1.0-SNAPSHOT/up-1.0-SNAPSHOT.pom";
    w.stub
        .queue([Reply::new(200).len(2048).part(&b[..1024]).then(Part::Hang)]);
    let t = Instant::now();
    let f = failed(w.ask(snapshot(stops)).await);
    assert!(
        matches!(f, Fault::Upstream(Failure::Unanswered, _)),
        "{f:?}"
    );
    assert_eq!(t.elapsed(), IDLE);
    assert!(w.fake.get(1, stops).is_none());

    // Kept and old: what is kept is served after a few seconds, and the
    // flight, left detached, keeps the new build.
    tokio::time::advance(Duration::from_secs(1800)).await;
    let newer: Vec<u8> = body(6 * 1024).into_iter().rev().collect();
    w.stub.queue([Reply::parts(&newer, 1024, gap)]);
    let old = stale_row(w.ask(snapshot(jar)).await);
    assert_eq!(w.bytes(&old), b);
    assert_eq!(w.c.census().detached, 1);
    w.settle().await;
    assert_eq!(w.bytes(&w.fake.get(1, jar).unwrap().row), newer);
    w.assert_empty();
}

/// Flights hold across threads: many requests on a runtime of several,
/// for a document and a file at once, some leaving, ask each once, and
/// nothing is held after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fetch_flights_hold_across_threads() {
    let w = Arc::new(world());
    let tgz = body(400_000);
    // By path: which is asked first is the threads'.
    let t = tgz.clone();
    w.stub.script(move |req| {
        let r = match req.url.ends_with("hello.tgz") {
            true => Reply::parts(&t, 40_000, Duration::from_millis(2)),
            false => Reply::ok(b"{}"),
        };
        r.after(Duration::from_millis(100))
    });
    let asks: Vec<_> = (0..40)
        .map(|i| {
            let (w, tgz) = (w.clone(), tgz.clone());
            tokio::spawn(async move {
                if i % 2 == 0 {
                    assert_eq!(w.bytes(&fresh_row(w.ask(meta("hello")).await)), b"{}");
                } else if i % 4 == 1 {
                    drop(w.ask(file("hello.tgz")).await);
                } else {
                    assert_eq!(w.body_of(w.ask(file("hello.tgz")).await).await, tgz);
                }
            })
        })
        .collect();
    for a in asks {
        a.await.unwrap();
    }
    assert_eq!(w.stub.gets(), 2);
    w.settle().await;
    assert_eq!(w.bytes(&w.fake.get(1, "hello.tgz").unwrap().row), tgz);
    w.assert_empty();
}

/// A file of proxy 1 of `bytes`, its sha256 expected, which may come
/// from `fallbacks` (each a stub, named `fb<i>`).
fn checked(path: &str, bytes: &[u8], fallbacks: &[&Arc<Stub>]) -> Want {
    let mut w = file(path);
    w.expect = Some(Expect::Sha256(Digest::of(bytes).hex()));
    w.fallbacks = fallbacks
        .iter()
        .enumerate()
        .map(|(i, s)| fetch::Fallback {
            name: format!("fb{i}"),
            from: fetch::From::Via((*s).clone()),
        })
        .collect();
    w
}

/// A file whose digest is expected comes from a fallback where the
/// upstream fails so (a 503, a 429, no answer, a reset), and is kept;
/// never where it has nothing there (a 404, kept as a miss), nor where
/// it refuses (a 403). The fallback is asked with the path in the
/// proxy's cache.
#[tokio::test(start_paused = true)]
async fn fallback_a_file_comes_from_one_where_the_upstream_fails() {
    let w = world();
    let fb = Arc::new(Stub::default());
    let tgz = body(100_000);
    let fails = [
        Reply::new(503),
        Reply::new(429),
        Reply::fail(UpError::Unreachable("connection refused".into())),
        Reply::fail(UpError::Timeout),
        Reply::new(200)
            .len(tgz.len() as u64)
            .part(&tgz[..10])
            .then(Part::Fail(UpError::Cut("reset after 10 bytes".into()))),
    ];
    for (i, fail) in fails.into_iter().enumerate() {
        let path = format!("hello-1.0.{i}.tgz");
        // Each on a proxy of its own: the upstream of one that failed
        // is asked after its fallbacks a while.
        let mut want = checked(&path, &tgz, &[&fb]);
        want.key.repo = i as i64 + 1;
        w.stub.queue([fail]);
        fb.queue([Reply::ok(&tgz)]);
        assert_eq!(w.body_of(w.ask(want).await).await, tgz, "{path}");
        w.settle().await;
        let kept = w.fake.get(i as i64 + 1, &path).expect("kept");
        assert_eq!(kept.row.sha256, Some(Digest::of(&tgz)));
    }
    let asked: Vec<String> = fb.asked().into_iter().map(|r| r.url).collect();
    assert_eq!(asked.len(), 5);
    assert_eq!(asked[0], "hello-1.0.0.tgz");
    // A 404: not there, and kept so; a 403: refused. Neither is asked
    // of the fallback (of proxies whose upstream did not fail).
    w.stub.queue([Reply::new(404), Reply::new(403)]);
    let mut want = checked("acme.tgz", &tgz, &[&fb]);
    want.key.repo = 7;
    let a = w.ask(want).await;
    assert!(matches!(a, Answer::Missing), "{a:?}");
    let miss = w.fake.get(7, "acme.tgz").expect("a miss kept");
    assert_eq!(miss.row.kind, CacheKind::Miss);
    let mut want = checked("acme.tgz", &tgz, &[&fb]);
    want.key.repo = 8;
    let f = failed(w.ask(want).await);
    assert!(
        matches!(f, Fault::Upstream(Failure::Answered(403), _)),
        "{f:?}"
    );
    assert_eq!(fb.asked().len(), 5);
}

/// A document, and a file whose digest is not known, come from the
/// upstream alone: its failure is theirs.
#[tokio::test(start_paused = true)]
async fn fallback_a_document_or_an_unchecked_file_comes_from_the_upstream_alone() {
    let w = world();
    let fb = Arc::new(Stub::default());
    fb.script(|_| Reply::ok(b"hello"));
    let mut doc = meta("hello");
    doc.fallbacks = checked("x", b"", &[&fb]).fallbacks;
    let mut bare = file("hello.tgz");
    bare.fallbacks = doc.fallbacks.clone();
    w.stub.queue([Reply::new(503), Reply::new(503)]);
    let f = failed(w.ask(doc).await);
    assert!(
        matches!(f, Fault::Upstream(Failure::Answered(503), _)),
        "{f:?}"
    );
    assert!(all(stream_or_fail(w.ask(bare).await)).await.is_err());
    assert!(fb.asked().is_empty());
    w.settle().await;
    assert_eq!(w.c.census().rest, 0);
}

/// The follower of an answer, or one that fails at once as an answer
/// that failed does.
fn stream_or_fail(a: Answer) -> Follower {
    match a {
        Answer::Stream(f) => f,
        Answer::Failed(f) => {
            struct Fails(Fault);
            impl pkgpod_proto::fetch::Follow for Fails {
                fn read(
                    self: Box<Self>,
                    _: u64,
                    _: Option<u64>,
                ) -> futures_util::stream::BoxStream<'static, std::io::Result<Bytes>>
                {
                    let e = std::io::Error::other(Broken(self.0));
                    futures_util::stream::once(async move { Err(e) }).boxed()
                }
            }
            Follower::new(
                None,
                String::new(),
                String::new(),
                String::new(),
                Box::new(Fails(f)),
            )
        }
        a => panic!("{a:?}"),
    }
}

/// Bytes not of their digest: those who followed the upstream's are cut
/// off before their last byte, and the flight goes on to the fallback,
/// whose right bytes are kept, and followed by who asks after.
#[tokio::test(start_paused = true)]
async fn fallback_a_wrong_digest_cuts_its_followers_and_moves_on() {
    let w = world();
    let fb = Arc::new(Stub::default());
    let right = body(150_000);
    let mut wrong = right.clone();
    wrong[149_999] ^= 1;
    w.stub
        .queue([Reply::parts(&wrong, 50_000, Duration::from_millis(10))]);
    fb.queue([Reply::parts(&right, 50_000, Duration::from_secs(1))]);
    let want = checked("v2/acme/blobs/x", &right, &[&fb]);
    let first = stream(w.ask(want.clone()).await);
    let e = all(first).await.expect_err("a clean end");
    let why = Broken::of(&e).expect("why");
    assert!(
        matches!(why, Fault::Upstream(Failure::Digest, _)),
        "{why:?}"
    );
    // The fallback's attempt, followed afresh.
    assert_eq!(w.body_of(w.ask(want.clone()).await).await, right);
    w.settle().await;
    assert_eq!(
        w.fake.get(1, "v2/acme/blobs/x").unwrap().row.sha256,
        Some(Digest::of(&right))
    );
    assert_eq!((w.stub.gets(), fb.gets()), (1, 1));
    w.assert_empty_but_rest();
}

/// A fallback that has nothing there, or fails, is passed for the next;
/// where none has the file, the request fails with every one's words,
/// the upstream's kind of failure, and nothing is kept (no miss).
#[tokio::test(start_paused = true)]
async fn fallback_one_that_fails_is_passed_and_none_keeps_a_miss() {
    let w = world();
    let (fb0, fb1) = (Arc::new(Stub::default()), Arc::new(Stub::default()));
    let tgz = body(1000);
    w.stub.queue([Reply::new(502), Reply::new(502)]);
    fb0.queue([Reply::new(404), Reply::new(404)]);
    fb1.queue([Reply::new(500), Reply::ok(&tgz)]);
    let f = failed(w.ask(checked("hello.tgz", &tgz, &[&fb0, &fb1])).await);
    let Fault::Upstream(kind, why) = f else {
        panic!("{f:?}")
    };
    assert_eq!(kind, Failure::Answered(502));
    assert!(
        why.contains("502") && why.contains("fallback fb0: hello.tgz: not there"),
        "{why}"
    );
    assert!(why.contains("fallback fb1: "), "{why}");
    assert!(w.fake.get(1, "hello.tgz").is_none());
    assert_eq!(w.c.census().rest, 2);
    // Again: fb0, which had nothing there, does not rest, so is asked
    // first; then the upstream and fb1, which rest, in their order.
    assert_eq!(
        w.body_of(w.ask(checked("hello.tgz", &tgz, &[&fb0, &fb1])).await)
            .await,
        tgz
    );
    assert_eq!((w.stub.gets(), fb0.gets(), fb1.gets()), (2, 2, 2));
    w.settle().await;
    assert!(w.fake.get(1, "hello.tgz").is_some());
    // fb1 answered: it rests no more; the upstream still does.
    assert_eq!(w.c.census().rest, 1);
}

/// A source a file failed to come from rests five minutes, for its
/// proxy and generation: its fallbacks are asked first meanwhile, the
/// upstream again once it is over, or once the proxy's upstream
/// changed. One that answers rests no more.
#[tokio::test(start_paused = true)]
async fn fallback_a_failing_source_rests_five_minutes() {
    let w = world();
    let fb = Arc::new(Stub::default());
    let tgz = body(1000);
    fb.script({
        let t = tgz.clone();
        move |_| Reply::ok(&t)
    });
    w.stub.script({
        let t = tgz.clone();
        move |_| Reply::ok(&t)
    });
    w.stub.queue([Reply::new(503)]);
    let ask = |n: u32| w.ask(checked(&format!("hello-{n}.tgz"), &tgz, &[&fb]));
    assert_eq!(w.body_of(ask(0).await).await, tgz);
    assert_eq!(w.c.census().rest, 1);
    // Resting: the fallback first, the upstream not asked.
    assert_eq!(w.body_of(ask(1).await).await, tgz);
    assert_eq!((w.stub.gets(), fb.gets()), (1, 2));
    tokio::time::advance(REST - Duration::from_secs(1)).await;
    assert_eq!(w.body_of(ask(2).await).await, tgz);
    assert_eq!((w.stub.gets(), fb.gets()), (1, 3));
    // Over: the upstream first again.
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(w.body_of(ask(3).await).await, tgz);
    assert_eq!((w.stub.gets(), fb.gets()), (2, 3));
    assert_eq!(w.c.census().rest, 0);
    // Resting again; then the proxy's upstream changed: its new
    // generation's upstream is asked first, and the old rests go.
    w.stub.queue([Reply::new(503)]);
    assert_eq!(w.body_of(ask(4).await).await, tgz);
    assert_eq!((w.stub.gets(), fb.gets()), (3, 4));
    let g = w.fake.bump(1);
    w.c.abort_repo(1, g);
    assert_eq!(w.c.census().rest, 0);
    let mut want = checked("hello-5.tgz", &tgz, &[&fb]);
    want.key.generation = g;
    assert_eq!(w.body_of(w.ask(want).await).await, tgz);
    assert_eq!((w.stub.gets(), fb.gets()), (4, 4));
    // Where every one rests, the upstream is still asked first.
    w.stub.queue([Reply::new(503)]);
    fb.queue([Reply::new(503)]);
    let mut want = checked("hello-6.tgz", &tgz, &[&fb]);
    want.key.generation = g;
    assert!(matches!(w.ask(want).await, Answer::Failed(_)));
    let mut want = checked("hello-7.tgz", &tgz, &[&fb]);
    want.key.generation = g;
    assert_eq!(w.body_of(w.ask(want).await).await, tgz);
    assert_eq!((w.stub.gets(), fb.gets()), (6, 5));
    w.c.forget_repo(1);
    assert_eq!(w.c.census().rest, 0);
}

/// What sources do is told to the webhooks: one that begins to rest,
/// once as failing, however often it fails and rests again before it
/// answers; one that answers after, as recovered, its rest over or not;
/// one that answers without having failed, nothing. Each names the
/// origin it was asked at. A proxy whose upstream changed forgets what
/// its sources did.
#[tokio::test(start_paused = true)]
async fn hooks_upstream_sources_failing_and_answering_again_are_told() {
    let w = world();
    let fb = Arc::new(Stub::default());
    let tgz = body(1000);
    fb.script({
        let t = tgz.clone();
        move |_| Reply::ok(&t)
    });
    w.stub.script({
        let t = tgz.clone();
        move |_| Reply::ok(&t)
    });
    let name = "https://registry.example.org/y";
    let ask = |n: u32| {
        let mut want = checked(&format!("hello-{n}.tgz"), &tgz, &[&fb]);
        want.fallbacks[0].name = name.into();
        w.ask(want)
    };
    let change = |fallback: Option<&str>, origin: &str, failing: bool| SourceChange {
        repo: 1,
        generation: 0,
        fallback: fallback.map(String::from),
        origin: Some(origin.into()),
        failing,
    };
    let (up, there) = ("http://127.0.0.1:9", "https://registry.example.org");
    assert_eq!(w.body_of(ask(0).await).await, tgz);
    assert!(w.c.source_changes().is_empty());
    // The upstream fails: told once, though it fails again once its
    // rest is over.
    w.stub.queue([Reply::new(503)]);
    assert_eq!(w.body_of(ask(1).await).await, tgz);
    assert_eq!(w.c.source_changes(), [change(None, up, true)]);
    tokio::time::advance(REST + Duration::from_secs(1)).await;
    w.stub.queue([Reply::new(503)]);
    assert_eq!(w.body_of(ask(2).await).await, tgz);
    assert!(w.c.source_changes().is_empty());
    // Its rest over, it answers: told once.
    tokio::time::advance(REST + Duration::from_secs(1)).await;
    assert_eq!(w.body_of(ask(3).await).await, tgz);
    assert_eq!(w.c.source_changes(), [change(None, up, false)]);
    assert_eq!(w.body_of(ask(4).await).await, tgz);
    assert!(w.c.source_changes().is_empty());
    // Both fail; the fallback answers while it rests.
    w.stub.queue([Reply::new(503)]);
    fb.queue([Reply::new(503)]);
    assert!(matches!(ask(5).await, Answer::Failed(_)));
    let both = [change(None, up, true), change(Some(name), there, true)];
    assert_eq!(w.c.source_changes(), both);
    w.stub.queue([Reply::new(503)]);
    assert_eq!(w.body_of(ask(6).await).await, tgz);
    assert_eq!(w.c.source_changes(), [change(Some(name), there, false)]);
    // The proxy's upstream changed: the upstream that failed is
    // forgotten, its answer at the new generation tells nothing.
    let g = w.fake.bump(1);
    w.c.abort_repo(1, g);
    let mut want = checked("hello-7.tgz", &tgz, &[&fb]);
    want.key.generation = g;
    assert_eq!(w.body_of(w.ask(want).await).await, tgz);
    assert!(w.c.source_changes().is_empty());
}

impl World {
    /// As [`World::assert_empty`], what rests left as it is.
    fn assert_empty_but_rest(&self) {
        let n = self.c.census();
        assert_eq!(
            Census {
                clients: n.clients,
                rest: n.rest,
                ..Census::default()
            },
            n
        );
        assert_eq!(self.fake.spools(), 0);
    }
}
