// SPDX-License-Identifier: AGPL-3.0-only

//! A flight: the one fetch of a key, a task of the coordinator's. It
//! asks the upstream (once a connection to its origin is free), and
//! keeps what it answers: a file written to a spool as it arrives,
//! hashed as it is written, the bytes that would end it held back from
//! its followers until it is whole, of the length and digest the
//! upstream said (then a follower that sends it on reads it to its end
//! while it is stored, [`super::Ends::Checked`]), and kept (then every
//! other follower); a 304 renews what was validated; a 404 is
//! kept as a miss, but where what is kept is pinned, which it renews
//! instead (a pinned file stays while the upstream has it no more). A
//! file whose digest is expected comes from the proxy's fallbacks in
//! turn where the upstream fails so ([`falls_back`]): each is an
//! attempt, whose followers are cut off as the next starts.
//! A side fetch is asked the same way, read into memory (a few MiB at
//! most, [`super::SIDE_MAX`]) and kept nowhere.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use futures_util::StreamExt;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use pkgpod_base::Digest;
use pkgpod_base::addr::{Address, Use};
use pkgpod_engine::cache::{CacheKind, CacheRow};
use pkgpod_proto::Failed;
use pkgpod_proto::fetch::{self, Derived, Fault, Key, UpRequest, UpResponse, Verb, Want};
use pkgpod_proto::rules::{Expect, Failure};
use tokio::sync::{Semaphore, watch};
use tokio::task::AbortHandle;

use super::{HEADERS, IDLE, Inner, Kept, WHOLE, renews, stopping};

/// Whether a source's failure `f` has a file asked of the next source,
/// a fallback: no answer (not reached, not in time, cut off), an error
/// of the server's (5xx) or one of too many requests (429), or bytes
/// not of their digest. Never that it has nothing there, nor a refusal.
pub(super) fn falls_back(f: &Fault) -> bool {
    match f {
        Fault::Upstream(Failure::Unanswered | Failure::Digest, _) => true,
        Fault::Upstream(Failure::Answered(st), _) => *st >= 500 || *st == 429,
        _ => false,
    }
}

/// One fetch of a key, as its followers see it.
pub(super) struct Flight {
    pub(super) key: Key,
    /// Taken as it started, before it asked: what it keeps is kept over
    /// what one of a lower seq keeps, never over one of a higher.
    pub(super) seq: i64,
    /// A file's GET: followed as it arrives.
    pub(super) file: bool,
    /// Waited for a part at a time, with no cap on the whole, and left
    /// detached by its last follower ([`super::uncapped`]): a file's
    /// GET, and a document's that may be as large as a file.
    pub(super) uncapped: bool,
    tx: watch::Sender<Progress>,
    /// A follower stopped waiting for it: one that would wait again is
    /// answered with what is kept at once.
    late: AtomicBool,
    abort: Mutex<Option<AbortHandle>>,
}

/// How far a flight is.
#[derive(Clone, Default)]
pub(super) struct Progress {
    /// Which source's answer it is: one more each time a source failed
    /// and the next is asked ([`Flight::retry`]). A follower of an
    /// earlier one is cut off.
    pub(super) attempt: u32,
    /// Why the last attempt before this one failed.
    pub(super) lost: Option<Fault>,
    /// What the upstream said of what it sends (a 2xx).
    pub(super) decided: Option<Arc<Decided>>,
    /// The bytes written to the spool.
    pub(super) written: u64,
    /// Those followers may read: all written, but the chunk that would
    /// let one end, held back until the end says whether they are
    /// right ([`hold`]).
    pub(super) verified: u64,
    /// The file is all written and right, of the length and the digest
    /// the upstream said, and is being stored: a follower that sends it
    /// on reads it to its end, whatever the store does after
    /// ([`super::Ends::Checked`]).
    pub(super) checked: bool,
    pub(super) end: Option<End>,
}

/// What the upstream said of what it sends, and where it is written.
pub(super) struct Decided {
    pub(super) len: Option<u64>,
    pub(super) content_type: String,
    pub(super) etag: String,
    pub(super) last_modified: String,
    /// The spool, open: read as it is written, and after it is kept
    /// under its digest (a GET's; a HEAD has none).
    pub(super) spool: Option<Arc<std::fs::File>>,
}

/// How a flight ended.
#[derive(Clone)]
pub(super) enum End {
    /// Kept (a file all written: its followers read it to the end).
    Kept(Box<CacheRow>),
    /// What was kept is fresh again (a 304).
    Renewed(Box<CacheRow>),
    /// Not kept: a row sent later is (a file's followers read it to the
    /// end, as it was whole and right).
    Newer,
    /// Not kept: the proxy's upstream changed (a file's followers read
    /// it to the end, as it was whole and right for the upstream they
    /// asked: the next request asks the new one).
    Changed,
    /// Nothing there (kept as a miss, but for a HEAD).
    Missing,
    /// Answered from another address, the client's to follow.
    Moved(String),
    /// A HEAD answered: what it said is decided.
    Head,
    Failed(Fault),
}

impl End {
    /// Whether the upstream answered for what it has: a slow one that
    /// did is asked again.
    fn answered(&self) -> bool {
        !matches!(self, End::Failed(_) | End::Changed)
    }
}

impl Flight {
    pub(super) fn new(key: Key, seq: i64, file: bool, uncapped: bool) -> Flight {
        Flight {
            key,
            seq,
            file,
            uncapped,
            tx: watch::channel(Progress::default()).0,
            late: AtomicBool::new(false),
            abort: Mutex::new(None),
        }
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<Progress> {
        self.tx.subscribe()
    }

    /// Ends it as `e`, unless it ended already: whether it did now.
    pub(super) fn end(&self, e: End) -> bool {
        self.tx.send_if_modified(|p| {
            if p.end.is_some() {
                return false;
            }
            p.end = Some(e);
            true
        })
    }

    pub(super) fn ended(&self) -> bool {
        self.tx.borrow().end.is_some()
    }

    pub(super) fn late(&self) -> bool {
        self.late.load(Ordering::SeqCst)
    }

    pub(super) fn set_late(&self) {
        self.late.store(true, Ordering::SeqCst);
    }

    /// Its task is `h`: aborted at once where it was stopped before
    /// (an upstream change between its start and now found no task).
    pub(super) fn set_abort(&self, h: AbortHandle) {
        *self.abort.lock().unwrap_or_else(|e| e.into_inner()) = Some(h);
        if self.ended()
            && let Some(h) = self.abort_handle()
        {
            h.abort();
        }
    }

    pub(super) fn abort_handle(&self) -> Option<AbortHandle> {
        self.abort.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// Its attempt failed (`why`), and the next source is asked: those
    /// who follow that attempt are cut off (what they read may not be
    /// what the next one sends), and the next is followed afresh.
    pub(super) fn retry(&self, why: Fault) {
        self.tx.send_modify(|p| {
            p.attempt += 1;
            p.decided = None;
            p.written = 0;
            p.verified = 0;
            p.checked = false;
            p.lost = Some(why);
        });
    }

    fn decide(&self, d: Decided) {
        self.tx.send_modify(|p| p.decided = Some(Arc::new(d)));
    }

    fn wrote(&self, written: u64, verified: u64) {
        self.tx.send_modify(|p| {
            p.written = written;
            p.verified = verified;
        });
    }

    /// Its file is all written and right ([`Progress::checked`]): what
    /// it held back is still held from the followers that wait for it
    /// to be stored.
    fn check(&self) {
        self.tx.send_modify(|p| p.checked = true);
    }

    /// Whether its file is checked and being stored: it ends on its
    /// own, whether a request follows it or not.
    pub(super) fn checked(&self) -> bool {
        self.tx.borrow().checked
    }
}

/// A flight's task's hold on it: however the task ends (aborted too),
/// it leaves the map, then its end is published (a failure, where it
/// has none), both under the map's lock ([`Landing::land`]). A request
/// that comes after finds no flight, so reads what it kept or starts
/// its own; one that found it running follows it to its end. None
/// follows a flight that already ended (one failed would answer it
/// 502).
pub(super) struct Landing {
    inner: Arc<Inner>,
    flight: Arc<Flight>,
}

impl Landing {
    pub(super) fn new(inner: Arc<Inner>, flight: Arc<Flight>) -> Landing {
        Landing { inner, flight }
    }

    /// Takes the flight out of the map and ends it as `e`, unless it
    /// ended already: whether it did now.
    fn land(&self, e: End) -> bool {
        let mut s = self.inner.shared();
        s.remove(&self.flight);
        self.flight.end(e)
    }
}

/// The failure of a fetch stopped before it ended.
fn stopped(inner: &Inner) -> Fault {
    if inner.stopping.load(Ordering::SeqCst) {
        stopping()
    } else {
        Fault::Upstream(Failure::Unanswered, "the fetch was stopped".into())
    }
}

impl Drop for Landing {
    fn drop(&mut self) {
        self.land(End::Failed(stopped(&self.inner)));
    }
}

/// What a flight asks for, of a [`Want`].
pub(super) struct Ask {
    from: fetch::From,
    kind: CacheKind,
    accept: Option<&'static str>,
    expect: Option<Expect>,
    fallbacks: Vec<fetch::Fallback>,
    limit: u64,
    also: Vec<Derived>,
    moves: bool,
    name: String,
    version: String,
    /// What is kept, to be asked for again: its validators sent, and
    /// renewed by a 304, or by a 404 where it is pinned.
    stale: Option<CacheRow>,
    /// What is kept is pinned: what replaces it is.
    pinned: bool,
}

impl Ask {
    pub(super) fn of(want: &Want, have: Option<CacheRow>) -> Ask {
        let pinned = have.as_ref().is_some_and(|r| r.pinned);
        Ask {
            from: want.from.clone(),
            kind: want.kind,
            accept: want.accept,
            expect: want.expect.clone(),
            fallbacks: want.fallbacks.clone(),
            limit: want.limit,
            also: want.also.clone(),
            moves: want.moves,
            name: want.name.clone(),
            version: want.version.clone(),
            stale: have.filter(|r| renews(want, r)),
            pinned,
        }
    }
}

/// A flight's task: it fetches, then ends the flight with what came
/// (a slow upstream that answered is asked again: its quiet ends).
pub(super) async fn run(inner: Arc<Inner>, flight: Arc<Flight>, ask: Ask, landing: Landing) {
    let end = fly(&inner, &flight, &ask).await;
    let answered = end.answered();
    if landing.land(end) && answered && flight.late() {
        inner.end_quiet(flight.key.repo, flight.key.generation);
    }
}

impl Ask {
    /// Whether what it asks for may come from a fallback: a file whose
    /// digest is expected, of a proxy that has some.
    fn falls_back(&self) -> bool {
        self.kind == CacheKind::File && self.expect.is_some() && !self.fallbacks.is_empty()
    }
}

/// Where `from` is asked for `key`, for the log.
fn url_of(from: &fetch::From, key: &Key) -> String {
    match from {
        fetch::From::Url(u) => u.to_string(),
        fetch::From::Via(_) => key.path.clone(),
    }
}

/// A source a flight asks: the upstream (no name), or a fallback.
type Source<'a> = (Option<&'a str>, &'a fetch::From);

/// The origin source `name` (`from`) is asked at, where it is known: a
/// URL's, a fallback's address's; none of an upstream asked its own way
/// (a registry's).
fn origin_of(name: Option<&str>, from: &fetch::From) -> Option<String> {
    let http = |text: &str| match Address::parse(text, Use::Named) {
        Ok(Address::Http(a)) => Some(a.origin().to_string()),
        _ => None,
    };
    match (from, name) {
        (fetch::From::Url(u), _) => Some(u.origin().to_string()),
        (fetch::From::Via(_), Some(n)) => http(n),
        (fetch::From::Via(_), None) => None,
    }
}

/// The words of source `name`'s failure `why`, as its flight tells it.
fn of_source(name: Option<&str>, why: &str) -> String {
    match name {
        None => why.to_string(),
        Some(n) => format!("fallback {n}: {why}"),
    }
}

/// Asks the upstream, and keeps what it answers: how the flight ends.
/// Where what is asked may come from a fallback ([`Ask::falls_back`]),
/// the proxy's fallbacks follow the upstream, those that failed lately
/// after the others: the next is asked where one fails as
/// [`falls_back`] says (a fallback, however it fails; it is not kept
/// as a miss), until one answers.
async fn fly(inner: &Arc<Inner>, flight: &Flight, ask: &Ask) -> End {
    let key = &flight.key;
    let mut sources: Vec<Source<'_>> = vec![(None, &ask.from)];
    if ask.falls_back() {
        sources.extend(
            ask.fallbacks
                .iter()
                .map(|f| (Some(f.name.as_str()), &f.from)),
        );
        let resting = inner.resting(key, sources.iter().map(|s| s.0));
        let mut order: Vec<usize> = (0..sources.len()).collect();
        order.sort_by_key(|i| resting[*i]);
        sources = order.into_iter().map(|i| sources[i]).collect();
    }
    let several = sources.len() > 1;
    let mut failed: Vec<(Option<&str>, Failure, String)> = Vec::new();
    for (i, &(name, from)) in sources.iter().enumerate() {
        let end = attempt(inner, flight, ask, name, from).await;
        let (kind, why) = match end {
            End::Failed(Fault::Upstream(kind, why)) if several => (kind, why),
            end => {
                if several && end.answered() {
                    inner.unrest(key, name);
                }
                return end;
            }
        };
        let f = Fault::Upstream(kind, why.clone());
        let next = falls_back(&f);
        if next {
            inner.rest(key, name, origin_of(name, from), &f);
        }
        if !(next || name.is_some()) || i + 1 == sources.len() {
            failed.push((name, kind, why));
            break;
        }
        // Its followers are told which source failed them.
        flight.retry(Fault::Upstream(kind, of_source(name, &why)));
        failed.push((name, kind, why));
    }
    // The upstream's kind of failure, where it was asked.
    let kind = failed
        .iter()
        .find(|f| f.0.is_none())
        .unwrap_or(&failed[0])
        .1;
    let words: Vec<String> = failed.iter().map(|f| of_source(f.0, &f.2)).collect();
    End::Failed(Fault::Upstream(kind, words.join("; ")))
}

/// One source's answer (`name`'s, `from`): a document's, all of it in
/// [`WHOLE`] at most, unless it may be as large as a file (as a file's,
/// its next bytes are waited for [`IDLE`] each, [`ask_of`]).
async fn attempt(
    inner: &Arc<Inner>,
    flight: &Flight,
    ask: &Ask,
    name: Option<&str>,
    from: &fetch::From,
) -> End {
    if flight.uncapped {
        return ask_of(inner, flight, ask, name, from).await;
    }
    tokio::time::timeout(WHOLE, ask_of(inner, flight, ask, name, from))
        .await
        .unwrap_or_else(|_| {
            End::Failed(Fault::Upstream(
                Failure::Unanswered,
                format!(
                    "{}: no whole answer in {} s",
                    url_of(from, &flight.key),
                    WHOLE.as_secs()
                ),
            ))
        })
}

/// The connections to one upstream origin, as a flight holds them: a
/// free one waited for, then held until it is dropped. The last that
/// goes forgets the origin.
pub(super) struct Origin {
    inner: Arc<Inner>,
    name: String,
    sem: Option<Arc<Semaphore>>,
    held: bool,
}

impl Origin {
    pub(super) fn new(inner: Arc<Inner>, name: String, sem: Arc<Semaphore>) -> Origin {
        Origin {
            inner,
            name,
            sem: Some(sem),
            held: false,
        }
    }

    /// Waits for a connection free, then holds it.
    async fn acquire(&mut self) {
        let sem = self.sem.as_ref().expect("held until dropped");
        if let Ok(p) = sem.acquire().await {
            p.forget();
            self.held = true;
        }
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        // Each clone is made and dropped under the lock, so its count
        // says who else asks or waits to.
        let mut s = self.inner.shared();
        let Some(sem) = self.sem.take() else { return };
        if self.held {
            sem.add_permits(1);
        }
        let last = Arc::strong_count(&sem) == 2;
        drop(sem);
        if last {
            s.origins.remove(&self.name);
        }
    }
}

/// Asks source `name` (the upstream: none) for `key` from `from`: its
/// answer's headers, in [`HEADERS`] at most, the wait for a connection
/// counted; the connection, held while its body is read; and where it
/// was asked.
async fn send(
    inner: &Arc<Inner>,
    key: &Key,
    name: Option<&str>,
    from: &fetch::From,
    headers: HeaderMap,
) -> Result<(Origin, UpResponse, String), Fault> {
    let via = match name {
        None => format!("via {}", key.repo),
        Some(n) => format!("via {} {n}", key.repo),
    };
    let (up, url, origin) = match from {
        fetch::From::Via(u) => (u.clone(), key.path.clone(), via),
        fetch::From::Url(u) => (
            inner.client(key.repo, key.generation).await?,
            u.to_string(),
            u.origin().to_string(),
        ),
    };
    let mut conn = inner.origin(&origin);
    let req = UpRequest {
        verb: key.verb,
        url: url.clone(),
        headers,
    };
    let asked = tokio::time::timeout(HEADERS, async {
        conn.acquire().await;
        up.send(req).await
    })
    .await;
    match asked {
        Err(_) => Err(Fault::Upstream(
            Failure::Unanswered,
            format!("{url}: no answer in {} s", HEADERS.as_secs()),
        )),
        Ok(Err(e)) => Err(Fault::Upstream(e.failure(), format!("{url}: {e}"))),
        Ok(Ok(r)) => Ok((conn, r, url)),
    }
}

/// The server's failure to store what came for `named` (the proxy and
/// the path), logged here: where it failed after the file was checked,
/// its followers that send it on had it whole, and the next request
/// fetches it again.
fn here(named: &str, e: pkgpod_base::Error) -> Fault {
    tracing::error!("{named}: what came could not be stored: {e}");
    Fault::Here(Failed { full: e.full() })
}

fn too_large(url: &str, limit: u64) -> End {
    End::Failed(Fault::Upstream(
        Failure::Unusable,
        format!("{url} is larger than {limit} bytes"),
    ))
}

fn not_its_digest(url: &str) -> End {
    End::Failed(Fault::Upstream(
        Failure::Digest,
        format!("{url}: its digest is not the one the upstream's metadata gives"),
    ))
}

/// The digest a file must have, hashed as it is written, so that it is
/// known right before it is stored (a sha256 too, which the store
/// hashes again as it names the file).
enum Hash {
    None,
    Sha1(sha1::Sha1, String),
    /// Of a digest that is none (not one written right), never right.
    Sha256(sha2::Sha256, Option<Digest>),
    Sha512(sha2::Sha512, Vec<u8>),
}

impl Hash {
    fn of(e: Option<&Expect>) -> Hash {
        use sha2::Digest as _;
        match e {
            Some(Expect::Sha1(h)) => Hash::Sha1(sha1::Sha1::new(), h.clone()),
            Some(Expect::Sha256(h)) => Hash::Sha256(sha2::Sha256::new(), h.parse().ok()),
            Some(Expect::Sha512(b)) => Hash::Sha512(sha2::Sha512::new(), b.clone()),
            None => Hash::None,
        }
    }

    fn update(&mut self, b: &[u8]) {
        use sha2::Digest as _;
        match self {
            Hash::None => {}
            Hash::Sha1(h, _) => h.update(b),
            Hash::Sha256(h, _) => h.update(b),
            Hash::Sha512(h, _) => h.update(b),
        }
    }

    fn matches(self) -> bool {
        use sha2::Digest as _;
        match self {
            Hash::None => true,
            Hash::Sha1(h, want) => {
                pkgpod_base::digest::hex(&h.finalize()).eq_ignore_ascii_case(want.trim())
            }
            Hash::Sha256(h, want) => want == Some(Digest(h.finalize().into())),
            Hash::Sha512(h, want) => h.finalize().as_slice() == want.as_slice(),
        }
    }
}

/// Whether the chunk that brought a file to `n` bytes is held back from
/// its followers until the file is whole and right: where a digest is
/// expected (every chunk may be the last, and a follower must not end
/// on bytes that turn out wrong), and where it is the last of the
/// length the upstream said (a client stops reading there). Then, a
/// follower that sends it on has it as it is stored, and the others
/// once it is kept ([`super::Ends`]). Else a follower reads all there
/// is: a fetch that stalls holds none back from those reading it as it
/// comes.
fn hold(ask: &Ask, len: Option<u64>, n: u64) -> bool {
    ask.expect.is_some() || len.is_some_and(|l| n >= l)
}

/// The value of header `k` of `hs`, or nothing.
fn header_str(hs: &HeaderMap, k: header::HeaderName) -> String {
    hs.get(k)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

/// Asks source `name` (the upstream: none) from `from`, and keeps what
/// it answers: how the attempt ends. A fallback that has nothing there
/// fails, and is kept as no miss.
async fn ask_of(
    inner: &Arc<Inner>,
    flight: &Flight,
    ask: &Ask,
    name: Option<&str>,
    from: &fetch::From,
) -> End {
    let key = &flight.key;
    let mut headers = HeaderMap::new();
    if let Some(a) = ask.accept {
        headers.insert(header::ACCEPT, HeaderValue::from_static(a));
    }
    if let Some(row) = &ask.stale {
        for (k, v) in [
            (header::IF_NONE_MATCH, &row.etag),
            (header::IF_MODIFIED_SINCE, &row.last_modified),
        ] {
            if let Ok(v) = HeaderValue::from_str(v)
                && !v.is_empty()
            {
                headers.insert(k, v);
            }
        }
    }
    let (_conn, resp, url) = match send(inner, key, name, from, headers).await {
        Ok(x) => x,
        Err(f) => return End::Failed(f),
    };
    let at = inner.now();
    let st = resp.status;
    if ask.moves && resp.final_url != url {
        return End::Moved(resp.final_url);
    }
    if st == StatusCode::NOT_MODIFIED
        && let Some(row) = &ask.stale
    {
        return renew(inner, flight, row, at).await;
    }
    if st == StatusCode::NOT_FOUND || st == StatusCode::GONE {
        if name.is_some() {
            return End::Failed(Fault::Upstream(
                Failure::Answered(st.as_u16()),
                format!("{url}: not there"),
            ));
        }
        // What is kept is pinned: it stays, served, fresh again as a
        // miss would be (where a pin came meanwhile, the engine keeps
        // the miss from replacing it).
        if let Some(row) = ask.stale.as_ref().filter(|r| r.pinned) {
            return renew(inner, flight, row, at).await;
        }
        if key.verb == Verb::Head {
            return End::Missing;
        }
        let miss = CacheRow {
            path: key.path.clone(),
            kind: CacheKind::Miss,
            sha256: None,
            size: 0,
            content_type: String::new(),
            etag: String::new(),
            last_modified: String::new(),
            fetched: at,
            used: at,
            pinned: false,
            name: ask.name.clone(),
            version: String::new(),
        };
        return match commit(inner, flight, vec![miss]).await {
            End::Kept(_) => End::Missing,
            e => e,
        };
    }
    if !st.is_success() {
        return End::Failed(Fault::Upstream(
            Failure::Answered(st.as_u16()),
            format!("the upstream answered {st} for {url}"),
        ));
    }
    let len = resp
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    let content_type = header_str(&resp.headers, header::CONTENT_TYPE);
    let etag = header_str(&resp.headers, header::ETAG);
    let last_modified = header_str(&resp.headers, header::LAST_MODIFIED);
    if key.verb == Verb::Head {
        flight.decide(Decided {
            len,
            content_type,
            etag,
            last_modified,
            spool: None,
        });
        return End::Head;
    }
    // Larger than is kept: not read at all.
    if len.is_some_and(|n| n > ask.limit) {
        return too_large(&url, ask.limit);
    }
    let repo = key.repo;
    // The proxy and the path, for the log.
    let named = format!("{}: {}", inner.backend.name(repo), key.path);
    let named2 = named.clone();
    let spooled = inner
        .blocking(move |b| {
            let store = b.store(repo).map_err(Fault::Here)?;
            let inc = store.incoming().map_err(|e| here(&named2, e))?;
            let spool = std::fs::File::open(inc.path())
                .map_err(|e| here(&named2, pkgpod_base::Error::io(inc.path(), e)))?;
            Ok((store, inc, spool))
        })
        .await;
    let (store, mut inc, spool) = match spooled {
        Ok(x) => x,
        Err(f) => return End::Failed(f),
    };
    flight.decide(Decided {
        len,
        content_type: content_type.clone(),
        etag: etag.clone(),
        last_modified: last_modified.clone(),
        spool: Some(Arc::new(spool)),
    });
    let mut hash = Hash::of(ask.expect.as_ref());
    let mut body = resp.body;
    let mut n = 0u64;
    loop {
        let next = if flight.uncapped {
            match tokio::time::timeout(IDLE, body.next()).await {
                Ok(next) => next,
                Err(_) => {
                    return End::Failed(Fault::Upstream(
                        Failure::Unanswered,
                        format!("{url}: no more of it in {} s", IDLE.as_secs()),
                    ));
                }
            }
        } else {
            body.next().await
        };
        let chunk = match next {
            None => break,
            Some(Ok(c)) => c,
            Some(Err(e)) => {
                return End::Failed(Fault::Upstream(e.failure(), format!("{url}: {e}")));
            }
        };
        let before = n;
        n += chunk.len() as u64;
        if n > ask.limit {
            return too_large(&url, ask.limit);
        }
        if let Err(e) = inc.write_all(&chunk) {
            return End::Failed(here(&named, pkgpod_base::Error::io(inc.path(), e)));
        }
        hash.update(&chunk);
        flight.wrote(n, if hold(ask, len, n) { before } else { n });
    }
    drop(body);
    if let Some(l) = len
        && l != n
    {
        return End::Failed(Fault::Upstream(
            Failure::Unanswered,
            format!("{url}: cut off after {n} of {l} bytes"),
        ));
    }
    if !hash.matches() {
        return not_its_digest(&url);
    }
    // Whole and right: nothing after this may fail as the upstream's
    // (a source that failed is followed by the next, its followers cut
    // off), and a follower that sends it on reads it to its end now,
    // while it is stored (a slow disk or commit leaves its client no
    // idle wait for its last bytes).
    flight.check();
    let (sha, size) = match inner
        .blocking(move |_| store.commit(inc, None).map_err(|e| here(&named, e)))
        .await
    {
        Ok(x) => x,
        Err(f) => return End::Failed(f),
    };
    let row = CacheRow {
        path: key.path.clone(),
        kind: ask.kind,
        sha256: Some(sha),
        size,
        content_type,
        etag,
        last_modified,
        fetched: at,
        used: inner.now(),
        pinned: ask.pinned,
        name: ask.name.clone(),
        version: ask.version.clone(),
    };
    let mut rows = vec![row.clone()];
    rows.extend(ask.also.iter().map(|d| CacheRow {
        path: d.path(&sha),
        kind: d.kind,
        ..row.clone()
    }));
    commit(inner, flight, rows).await
}

/// Keeps `rows` (the first the one asked for) as flight `flight`'s.
async fn commit(inner: &Inner, flight: &Flight, rows: Vec<CacheRow>) -> End {
    let (repo, generation, seq) = (flight.key.repo, flight.key.generation, flight.seq);
    let kept = inner
        .blocking(move |b| {
            let k = b
                .commit(repo, generation, seq, &rows)
                .map_err(Fault::Here)?;
            Ok((k, rows))
        })
        .await;
    match kept {
        Ok((Kept::Kept, mut rows)) => End::Kept(Box::new(rows.swap_remove(0))),
        Ok((Kept::Newer, _)) => End::Newer,
        Ok((Kept::Changed, _)) => End::Changed,
        Err(f) => End::Failed(f),
    }
}

/// The upstream said `row`, kept and validated, has not changed (at
/// `at`): it is renewed, if it is still what is kept.
async fn renew(inner: &Inner, flight: &Flight, row: &CacheRow, at: i64) -> End {
    let (repo, generation, seq) = (flight.key.repo, flight.key.generation, flight.seq);
    let (path, sha) = (row.path.clone(), row.sha256);
    let kept = inner
        .blocking(move |b| {
            b.renew(repo, generation, seq, &path, sha.as_ref(), at)
                .map_err(Fault::Here)
        })
        .await;
    match kept {
        Ok(Kept::Kept) => End::Renewed(Box::new(CacheRow {
            fetched: at,
            ..row.clone()
        })),
        Ok(Kept::Newer) => End::Newer,
        Ok(Kept::Changed) => End::Changed,
        Err(f) => End::Failed(f),
    }
}

/// What a side fetch is answered with: the bytes, `None` where the
/// upstream has nothing there.
pub(super) type SideAnswer = Result<Option<Bytes>, Fault>;

/// A side fetch, as those who wait for it see it.
pub(super) struct Side {
    pub(super) key: Key,
    tx: watch::Sender<Option<SideAnswer>>,
    abort: Mutex<Option<AbortHandle>>,
}

impl Side {
    pub(super) fn new(key: Key) -> Side {
        Side {
            key,
            tx: watch::channel(None).0,
            abort: Mutex::new(None),
        }
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<Option<SideAnswer>> {
        self.tx.subscribe()
    }

    /// Answers it with `r`, unless it is answered already.
    pub(super) fn end(&self, r: SideAnswer) {
        self.tx.send_if_modified(|v| {
            if v.is_some() {
                return false;
            }
            *v = Some(r);
            true
        });
    }

    /// Its task is `h`: aborted at once where it was stopped before,
    /// as a flight's ([`Flight::set_abort`]).
    pub(super) fn set_abort(&self, h: AbortHandle) {
        *self.abort.lock().unwrap_or_else(|e| e.into_inner()) = Some(h);
        if self.tx.borrow().is_some()
            && let Some(h) = self.abort_handle()
        {
            h.abort();
        }
    }

    pub(super) fn abort_handle(&self) -> Option<AbortHandle> {
        self.abort.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

/// A side fetch's task's hold on it, as [`Landing`]'s: out of the map,
/// then answered, so that none asks one already answered (a failure
/// would be its answer too).
pub(super) struct SideLanding {
    inner: Arc<Inner>,
    side: Arc<Side>,
}

impl SideLanding {
    pub(super) fn new(inner: Arc<Inner>, side: Arc<Side>) -> SideLanding {
        SideLanding { inner, side }
    }

    /// Takes the side fetch out of the map and answers it with `r`,
    /// unless it is answered already.
    fn land(&self, r: SideAnswer) {
        let mut s = self.inner.shared();
        if s.sides
            .get(&self.side.key)
            .is_some_and(|x| Arc::ptr_eq(x, &self.side))
        {
            s.sides.remove(&self.side.key);
        }
        self.side.end(r);
    }
}

impl Drop for SideLanding {
    fn drop(&mut self) {
        self.land(Err(stopped(&self.inner)));
    }
}

/// A side fetch's task: [`WHOLE`] at most.
pub(super) async fn run_side(
    inner: Arc<Inner>,
    side: Arc<Side>,
    from: fetch::From,
    accept: Option<&'static str>,
    limit: u64,
    landing: SideLanding,
) {
    let r = tokio::time::timeout(WHOLE, side_fly(&inner, &side.key, &from, accept, limit))
        .await
        .unwrap_or_else(|_| {
            Err(Fault::Upstream(
                Failure::Unanswered,
                format!(
                    "{}: no whole answer in {} s",
                    side.key.path,
                    WHOLE.as_secs()
                ),
            ))
        });
    landing.land(r);
}

async fn side_fly(
    inner: &Arc<Inner>,
    key: &Key,
    from: &fetch::From,
    accept: Option<&'static str>,
    limit: u64,
) -> SideAnswer {
    let get = Key {
        verb: Verb::Get,
        ..key.clone()
    };
    let mut headers = HeaderMap::new();
    if let Some(a) = accept {
        headers.insert(header::ACCEPT, HeaderValue::from_static(a));
    }
    let (_conn, resp, url) = send(inner, &get, None, from, headers).await?;
    let st = resp.status;
    if st == StatusCode::NOT_FOUND || st == StatusCode::GONE {
        return Ok(None);
    }
    if !st.is_success() {
        return Err(Fault::Upstream(
            Failure::Answered(st.as_u16()),
            format!("the upstream answered {st} for {url}"),
        ));
    }
    let large = || {
        Fault::Upstream(
            Failure::Unusable,
            format!("{url} is larger than {limit} bytes"),
        )
    };
    if resp
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .is_some_and(|n| n > limit)
    {
        return Err(large());
    }
    let mut out = Vec::new();
    let mut body = resp.body;
    while let Some(c) = body.next().await {
        let c = c.map_err(|e| Fault::Upstream(e.failure(), format!("{url}: {e}")))?;
        if (out.len() + c.len()) as u64 > limit {
            return Err(large());
        }
        out.extend_from_slice(&c);
    }
    Ok(Some(Bytes::from(out)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A flight or side fetch stopped before its task was known (an
    /// upstream change between its start and then) aborts the task as
    /// it is known; one not stopped keeps it to abort later.
    #[tokio::test]
    async fn fetch_a_flight_stopped_before_its_task_is_known_aborts_it() {
        let pending = || tokio::spawn(std::future::pending::<()>());
        let f = Flight::new(Key::get(1, 0, "hello"), 1, true, true);
        f.end(End::Failed(super::super::changed()));
        let t = pending();
        f.set_abort(t.abort_handle());
        assert!(t.await.unwrap_err().is_cancelled());
        let x = Side::new(Key::get(1, 0, "hello.sha1"));
        x.end(Err(super::super::changed()));
        let t = pending();
        x.set_abort(t.abort_handle());
        assert!(t.await.unwrap_err().is_cancelled());
        // Running on: kept.
        let f = Flight::new(Key::get(1, 0, "acme"), 2, true, true);
        let t = pending();
        f.set_abort(t.abort_handle());
        let h = f.abort_handle().expect("kept");
        assert!(!t.is_finished());
        h.abort();
        assert!(t.await.unwrap_err().is_cancelled());
    }

    /// A flight leaves the map before it ends, and a side fetch before
    /// it is answered, under the map's lock, whether its task ends it or
    /// is dropped: a request that looks at the map meanwhile finds it
    /// running or not at all, never ended (it would follow a failure and
    /// be answered 502 where it should start its own fetch).
    #[test]
    fn fetch_a_flight_leaves_the_map_before_it_ends() {
        let c = super::super::Coordinator::new();
        let inner = c.inner.clone();
        for (n, landed) in [true, false].into_iter().enumerate() {
            let key = Key::get(1, 0, format!("hello-{n}"));
            let f = Arc::new(Flight::new(key.clone(), 1, true, true));
            let x = Arc::new(Side::new(key.clone()));
            {
                let mut s = inner.shared();
                let e = super::super::Entry {
                    flight: f.clone(),
                    subs: 1,
                    detached: false,
                };
                s.flights.insert(key.clone(), e);
                s.sides.insert(key.clone(), x.clone());
            }
            let flight = Landing::new(inner.clone(), f.clone());
            let side = SideLanding::new(inner.clone(), x.clone());
            // A request looking at the map meanwhile.
            let looking = inner.shared();
            let t = std::thread::spawn(move || {
                if landed {
                    flight.land(End::Missing);
                    side.land(Ok(None));
                } else {
                    drop((flight, side));
                }
            });
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert!(!f.ended(), "{landed}: ended in the map");
            assert!(x.subscribe().borrow().is_none(), "{landed}: answered");
            drop(looking);
            t.join().unwrap();
            assert!(f.ended() && x.subscribe().borrow().is_some());
            let s = inner.shared();
            assert!(!s.flights.contains_key(&key) && !s.sides.contains_key(&key));
        }
    }

    #[test]
    fn fetch_digests_are_checked_as_written() {
        use sha2::Digest as _;
        let body = b"hello acme";
        let sha1 = pkgpod_base::digest::hex(&sha1::Sha1::digest(body));
        let sha512 = sha2::Sha512::digest(body).to_vec();
        for (e, right) in [
            (None, true),
            (Some(Expect::Sha1(sha1.to_uppercase())), true),
            (Some(Expect::Sha1("00".repeat(20))), false),
            (Some(Expect::Sha512(sha512.clone())), true),
            (Some(Expect::Sha512(vec![0; 64])), false),
            // Before it is stored, as an OCI digest or bare.
            (
                Some(Expect::Sha256(format!("sha256:{}", Digest::of(body).hex()))),
                true,
            ),
            (Some(Expect::Sha256(Digest::of(body).hex())), true),
            (Some(Expect::Sha256("00".repeat(32))), false),
            (Some(Expect::Sha256("not a digest".into())), false),
        ] {
            let mut h = Hash::of(e.as_ref());
            h.update(&body[..5]);
            h.update(&body[5..]);
            assert_eq!(h.matches(), right, "{e:?}");
        }
    }
}
