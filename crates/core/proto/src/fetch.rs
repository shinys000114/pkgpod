// SPDX-License-Identifier: AGPL-3.0-only

//! What a proxy asks its upstream through the server's one fetch
//! coordinator, and what it is answered ([`Want`], [`Answer`]); and the
//! upstream the coordinator asks ([`Upstream`]), which a format with
//! its own way to ask (an OCI registry's tokens) gives it. One fetch
//! for each [`Key`] runs at a time, the coordinator's own and no
//! request's: a request only follows it, and leaving does not end it.
//! A format never sees what orders the fetches' rows, nor the clients
//! and secrets they are sent with.
//!
//! `From` here is where a fetch asks, not the conversion trait: name it
//! by its path (`fetch::From`) where both are used.

use std::sync::Arc;

use bytes::Bytes;
use futures_util::stream::BoxStream;
use http::{HeaderMap, StatusCode};
use pkgpod_base::Digest;
use pkgpod_base::addr::HttpAddr;
use pkgpod_engine::cache::{CacheKind, CacheRow};

use crate::host::Failed;
use crate::rules::{BoxFuture, Expect, Failure};

/// Which fetch a request is: one runs for each at a time, and the
/// requests that want the same follow it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    /// The proxy's id (not its name: one made again under the name is
    /// another).
    pub repo: i64,
    /// The proxy's upstream generation, which a change of its upstream
    /// bumps: a fetch of an older one is never kept nor followed by a
    /// request of a newer one.
    pub generation: i64,
    /// The path in the proxy's cache.
    pub path: String,
    pub verb: Verb,
}

impl Key {
    /// The GET of `path`.
    pub fn get(repo: i64, generation: i64, path: impl Into<String>) -> Key {
        Key {
            repo,
            generation,
            path: path.into(),
            verb: Verb::Get,
        }
    }

    /// The HEAD of `path`: what a file not kept is, asked without its
    /// body, and kept nowhere. It is answered as a [`Answer::Stream`]
    /// whose body is empty, with what the upstream said of the file.
    pub fn head(repo: i64, generation: i64, path: impl Into<String>) -> Key {
        Key {
            verb: Verb::Head,
            ..Key::get(repo, generation, path)
        }
    }
}

/// How the upstream is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verb {
    Get,
    Head,
}

impl Verb {
    pub fn method(self) -> http::Method {
        match self {
            Verb::Get => http::Method::GET,
            Verb::Head => http::Method::HEAD,
        }
    }
}

/// Where a fetch asks.
#[derive(Clone)]
pub enum From {
    /// This address (under the proxy's upstream, or one its metadata
    /// names, parsed as such: `Use::Named`), asked as any is, held to
    /// the proxy's reach.
    Url(HttpAddr),
    /// Through this upstream, which asks in its own way.
    Via(Arc<dyn Upstream>),
}

impl std::fmt::Debug for From {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            From::Url(u) => f.debug_tuple("Url").field(&u.to_string()).finish(),
            From::Via(_) => f.write_str("Via(..)"),
        }
    }
}

/// A row a fetch keeps with its own, in the same commit or not at all:
/// the same bytes at another path, named by their digest (an OCI
/// manifest asked for by tag is kept by its digest too).
#[derive(Debug, Clone, PartialEq)]
pub struct Derived {
    /// What the path starts with: the bytes' digest, as
    /// `sha256:<hex>`, follows.
    pub prefix: String,
    pub kind: CacheKind,
}

impl Derived {
    /// Its path, for bytes of digest `sha`.
    pub fn path(&self, sha: &Digest) -> String {
        format!("{}sha256:{}", self.prefix, sha.hex())
    }
}

/// Where a file may come from where the upstream failed: one of a
/// proxy's `fallbacks` ([`Want::fallbacks`]).
#[derive(Debug, Clone)]
pub struct Fallback {
    /// Its address, as set: what the log names it by, and what rests a
    /// while once it failed.
    pub name: String,
    /// How it is asked (as [`From::Via`] an upstream that knows where
    /// the file is there; asked with the path in the proxy's cache).
    pub from: From,
}

/// What a proxy asks for.
#[derive(Debug, Clone)]
pub struct Want {
    pub key: Key,
    /// What it is kept as: a file is kept until evicted, a document
    /// asked for again once older than `ttl`.
    pub kind: CacheKind,
    /// Whether a file kept is asked for again once old, as a document
    /// is (a file server's, whose files are replaced under their name).
    pub renewable: bool,
    /// How long what is kept is fresh, in seconds.
    pub ttl: i64,
    /// What is kept at the path, as the caller read it: answered from
    /// at once where it is fresh; read again before the upstream is
    /// asked.
    pub have: Option<CacheRow>,
    /// Where it is asked.
    pub from: From,
    /// What to ask the upstream for it in (an Accept header).
    pub accept: Option<&'static str>,
    /// What it must hash to, as the upstream's metadata says.
    pub expect: Option<Expect>,
    /// Where a file whose digest is expected may come from where the
    /// upstream fails (not reached, not in time, cut off, a 5xx, a 429,
    /// not of its digest; never where it has nothing there), in order,
    /// those that failed lately last. A document, or a file whose digest
    /// is not known, comes from the upstream alone.
    pub fallbacks: Vec<Fallback>,
    /// Its largest size, in bytes: past it, nothing is kept.
    pub limit: u64,
    /// The rows kept with it.
    pub also: Vec<Derived>,
    /// Whether an answer from another address than the one asked (a
    /// redirect followed) is [`Answer::Moved`], for the client to go
    /// there, and not kept: a file server's directory asked without its
    /// slash.
    pub moves: bool,
    /// The package and the version it is a file of (statistics, pins).
    pub name: String,
    pub version: String,
}

impl Want {
    /// `key` from `from`, of kind `kind` and at most `limit` bytes: not
    /// renewable, fresh for no time, nothing kept, nothing else said.
    pub fn new(key: Key, kind: CacheKind, from: From, limit: u64) -> Want {
        Want {
            key,
            kind,
            renewable: false,
            ttl: 0,
            have: None,
            from,
            accept: None,
            expect: None,
            fallbacks: Vec::new(),
            limit,
            also: Vec::new(),
            moves: false,
            name: String::new(),
            version: String::new(),
        }
    }
}

/// What a proxy is answered.
#[derive(Debug)]
pub enum Answer {
    /// What is kept, fresh (or just fetched and kept).
    Fresh(CacheRow),
    /// What is kept, old: the upstream did not answer in time, or could
    /// not be asked.
    Stale(CacheRow),
    /// A file as it arrives, while it is kept; for a HEAD
    /// ([`Key::head`]), what the upstream said of it, with no body.
    Stream(Follower),
    /// The upstream has nothing there.
    Missing,
    /// The upstream moved it there (a file server's directory without
    /// its slash).
    Moved(String),
    /// Nothing to answer with.
    Failed(Fault),
}

/// Why a proxy has nothing to answer with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// The upstream's: not reached, not in time, an error, not what its
    /// digest says, larger than is kept. Its kind, which the server's
    /// log is told by, and why, in words that may name its address: the
    /// server logs them, a group's log and a writer's prefetch report
    /// them; a client is told only that the upstream could not be asked
    /// (a 502).
    Upstream(Failure, String),
    /// The server's own: what the upstream sent could not be stored or
    /// recorded (logged where it failed).
    Here(Failed),
}

/// Why a file a request followed was cut off ([`Follower`]'s error, an
/// I/O error's inner one): how its fetch failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Broken(pub Fault);

impl Broken {
    /// What broke `e`, an error a follower ended with, if it says.
    pub fn of(e: &std::io::Error) -> Option<&Fault> {
        e.get_ref()?.downcast_ref::<Broken>().map(|b| &b.0)
    }
}

impl std::fmt::Display for Broken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the upstream's file could not be fetched whole")
    }
}

impl std::error::Error for Broken {}

/// An upstream's failure to answer, as a proxy is told it.
impl std::convert::From<UpError> for Fault {
    fn from(e: UpError) -> Fault {
        Fault::Upstream(e.failure(), e.to_string())
    }
}

/// A file as it is fetched: what the upstream said of it, and its
/// bytes as they arrive and are checked.
pub struct Follower {
    /// Its length, if the upstream said it.
    pub len: Option<u64>,
    pub content_type: String,
    pub etag: String,
    pub last_modified: String,
    read: Box<dyn Follow>,
}

/// How a [`Follower`] reads the file it follows.
pub trait Follow: Send {
    /// Its bytes from `start` through `end` (to its end: none), as
    /// they arrive and are checked: a stream that ends only once the
    /// last of them is, and fails before it if the fetch does (cut off,
    /// not what its digest says, larger than is kept, the server
    /// stopping). The file's digest is checked at its end: a range
    /// that ends before the last of the file's bytes may end cleanly
    /// before it is, and the file then turn out not of its digest.
    fn read(
        self: Box<Self>,
        start: u64,
        end: Option<u64>,
    ) -> BoxStream<'static, std::io::Result<Bytes>>;
}

impl Follower {
    pub fn new(
        len: Option<u64>,
        content_type: String,
        etag: String,
        last_modified: String,
        read: Box<dyn Follow>,
    ) -> Follower {
        Follower {
            len,
            content_type,
            etag,
            last_modified,
            read,
        }
    }

    /// Its bytes, whole.
    pub fn body(self) -> BoxStream<'static, std::io::Result<Bytes>> {
        self.read.read(0, None)
    }

    /// Its bytes from `start` through `end` (inclusive; to its end:
    /// none).
    pub fn range(self, start: u64, end: Option<u64>) -> BoxStream<'static, std::io::Result<Bytes>> {
        self.read.read(start, end)
    }
}

impl std::fmt::Debug for Follower {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Follower")
            .field("len", &self.len)
            .field("content_type", &self.content_type)
            .field("etag", &self.etag)
            .field("last_modified", &self.last_modified)
            .finish_non_exhaustive()
    }
}

/// What a [`Watched`] tells of an answer that ended before its end: the
/// line to log, and whether its client left (else it was cut off here).
pub type Tell = Box<dyn Fn(&str, bool) + Send + Sync>;

/// A file's bytes as a proxy sends them to its client while they are
/// fetched ([`Follower`]'s), which tell the server's log where the
/// answer ends before its end: an error (its fetch failed, or what came
/// could not be read here), an end short of the length said, or its
/// client gone (the body dropped before its end; one dropped once all
/// its length is sent is whole, as the server need not ask a body of a
/// known length for its end).
pub struct Watched<S> {
    body: S,
    /// What was asked, and of which upstream.
    what: String,
    sent: u64,
    /// The length the answer says, if it says one.
    len: Option<u64>,
    over: bool,
    tell: Tell,
}

impl<S> Watched<S> {
    /// `body`, the answer to `what` (what was asked, and of which
    /// upstream), which says it is `len` bytes long, if it says: where
    /// it ends before its end, `tell` is given the line to log, and
    /// whether its client left (else it was cut off here).
    pub fn new(
        body: S,
        what: String,
        len: Option<u64>,
        tell: impl Fn(&str, bool) + Send + Sync + 'static,
    ) -> Watched<S> {
        Watched {
            body,
            what,
            sent: 0,
            len,
            over: false,
            tell: Box::new(tell),
        }
    }

    /// It ends here, before its end: `why`, or its client left (none).
    fn cut(&mut self, why: Option<&str>) {
        self.over = true;
        let at = match self.len {
            Some(n) => format!("{} of {n} bytes", self.sent),
            None => format!("{} bytes", self.sent),
        };
        let (line, left) = match why {
            Some(w) => (
                format!("{}: the answer ended after {at}: {w}", self.what),
                false,
            ),
            None => (format!("{}: the client left after {at}", self.what), true),
        };
        (self.tell)(&line, left);
    }
}

/// Why a file's bytes stopped coming, of `e`, the error its follower
/// ended with: how its fetch failed, where it says.
fn why_cut(e: &std::io::Error) -> String {
    match Broken::of(e) {
        Some(Fault::Upstream(_, why)) => why.clone(),
        Some(Fault::Here(f)) => format!("the server: {f} (logged where it failed)"),
        None => format!("reading what came: {e}"),
    }
}

impl<S, B> futures_util::Stream for Watched<S>
where
    S: futures_util::Stream<Item = std::io::Result<B>> + Unpin,
    B: AsRef<[u8]>,
{
    type Item = std::io::Result<B>;

    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use futures_util::StreamExt;
        let me = self.get_mut();
        if me.over {
            return std::task::Poll::Ready(None);
        }
        let next = std::task::ready!(me.body.poll_next_unpin(cx));
        match &next {
            Some(Ok(b)) => me.sent += b.as_ref().len() as u64,
            Some(Err(e)) => me.cut(Some(&why_cut(e))),
            None if me.len.is_some_and(|n| me.sent < n) => {
                me.cut(Some("its fetch ended short of it"));
            }
            None => me.over = true,
        }
        std::task::Poll::Ready(next)
    }
}

impl<S> Drop for Watched<S> {
    fn drop(&mut self) {
        if !self.over && self.len != Some(self.sent) {
            self.cut(None);
        }
    }
}

/// An upstream, as the coordinator asks it: built on the server's
/// egress rules (which addresses a proxy may reach), and a test's
/// script in its tests. Async only, so that a fetch can be stopped.
pub trait Upstream: Send + Sync {
    /// Sends `req`: the answer's status and headers, its body to read.
    fn send(&self, req: UpRequest) -> BoxFuture<'static, Result<UpResponse, UpError>>;
}

/// What the coordinator asks an upstream.
#[derive(Debug, Clone)]
pub struct UpRequest {
    pub verb: Verb,
    /// Of a [`From::Url`], its address in its normal form; of a
    /// [`From::Via`], the path in the proxy's cache
    /// ([`Key::path`]), which that upstream knows where to ask for.
    pub url: String,
    /// Accept, and the validators of what is kept (If-None-Match,
    /// If-Modified-Since).
    pub headers: HeaderMap,
}

/// An upstream's answer.
pub struct UpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    /// Where it was answered, after the redirects it followed.
    pub final_url: String,
    pub body: BoxStream<'static, Result<Bytes, UpError>>,
}

impl std::fmt::Debug for UpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpResponse")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .field("final_url", &self.final_url)
            .finish_non_exhaustive()
    }
}

/// Why an upstream gave no answer, or no whole one. The words may name
/// its address: they are the operator's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpError {
    /// Not asked: the address is one the proxy may not reach, or names
    /// nothing that can be asked.
    Refused(String),
    /// Not reached: its name not found, the connection refused, a
    /// redirect not followed.
    Unreachable(String),
    /// No answer, or no more of it, in time.
    Timeout,
    /// The answer was cut off as it was read.
    Cut(String),
    /// What it answered cannot be used: a token reply (an OCI
    /// registry's) with no token, or larger than is read.
    Unusable(String),
    /// An error of this status, in words of the upstream's own client
    /// (an OCI registry's, which reads what its error says): a status
    /// answered that is not that it has nothing there.
    Answered(u16, String),
}

impl UpError {
    /// The kind of failure the server's log tells it as.
    pub fn failure(&self) -> Failure {
        match self {
            UpError::Refused(_) => Failure::Nowhere,
            UpError::Unreachable(_) | UpError::Timeout | UpError::Cut(_) => Failure::Unanswered,
            UpError::Unusable(_) => Failure::Unusable,
            UpError::Answered(st, _) => Failure::Answered(*st),
        }
    }
}

impl std::fmt::Display for UpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpError::Refused(why)
            | UpError::Unreachable(why)
            | UpError::Cut(why)
            | UpError::Unusable(why)
            | UpError::Answered(_, why) => f.write_str(why),
            UpError::Timeout => f.write_str("no answer in time"),
        }
    }
}

impl std::error::Error for UpError {}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Mutex;

    use futures_util::StreamExt;

    use super::*;

    /// A scripted answer: its status and its body's chunks.
    type Scripted = Result<(u16, Vec<&'static [u8]>), UpError>;

    /// An upstream that answers every request with its script's next
    /// answer, and records what it was asked.
    #[derive(Default)]
    struct Script {
        asked: Mutex<Vec<UpRequest>>,
        answers: Mutex<Vec<Scripted>>,
    }

    impl Upstream for Script {
        fn send(&self, req: UpRequest) -> BoxFuture<'static, Result<UpResponse, UpError>> {
            let url = req.url.clone();
            self.asked.lock().unwrap().push(req);
            let next = self.answers.lock().unwrap().remove(0);
            Box::pin(async move {
                let (status, chunks) = next?;
                let body = futures_util::stream::iter(
                    chunks.into_iter().map(|c| Ok(Bytes::from_static(c))),
                );
                Ok(UpResponse {
                    status: StatusCode::from_u16(status).unwrap(),
                    headers: HeaderMap::new(),
                    final_url: url,
                    body: body.boxed(),
                })
            })
        }
    }

    /// A file of these bytes, all there.
    struct Whole(&'static [u8]);

    impl Follow for Whole {
        fn read(
            self: Box<Self>,
            start: u64,
            end: Option<u64>,
        ) -> BoxStream<'static, std::io::Result<Bytes>> {
            let end = end.map_or(self.0.len(), |e| e as usize + 1);
            let b = Bytes::from_static(&self.0[start as usize..end]);
            futures_util::stream::once(async move { Ok(b) }).boxed()
        }
    }

    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}

    /// What a request asks and is answered crosses threads: the
    /// coordinator's task runs on any.
    #[test]
    fn fetch_port_types_cross_threads() {
        assert_send::<Want>();
        assert_sync::<Want>();
        assert_send::<Answer>();
        assert_send::<UpResponse>();
        assert_send::<Follower>();
        assert_send::<From>();
        assert_sync::<From>();
    }

    /// A GET and a HEAD of a path are two fetches, and so is the same
    /// path of another generation or another proxy.
    #[test]
    fn fetch_keys_differ_by_verb_generation_and_proxy() {
        let keys: HashSet<Key> = [
            Key::get(1, 0, "hello/1.0.0.tgz"),
            Key::head(1, 0, "hello/1.0.0.tgz"),
            Key::get(1, 1, "hello/1.0.0.tgz"),
            Key::get(2, 0, "hello/1.0.0.tgz"),
            Key::get(1, 0, "hello/1.0.1.tgz"),
        ]
        .into_iter()
        .collect();
        assert_eq!(keys.len(), 5);
        assert!(keys.contains(&Key::get(1, 0, String::from("hello/1.0.0.tgz"))));
        assert_eq!(Key::head(1, 0, "x").verb.method(), http::Method::HEAD);
        assert_eq!(Key::get(1, 0, "x").verb.method(), http::Method::GET);
    }

    /// A want says nothing it was not told.
    #[test]
    fn fetch_want_defaults() {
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
            From::Url(at),
            1 << 20,
        );
        assert!(!w.renewable);
        assert_eq!(w.ttl, 0);
        assert!(w.have.is_none() && w.accept.is_none() && w.expect.is_none());
        assert!(w.also.is_empty() && w.name.is_empty() && w.version.is_empty());
        assert!(w.fallbacks.is_empty());
        assert!(!w.moves);
        assert_eq!(w.limit, 1 << 20);
        assert_eq!(format!("{:?}", w.from), "Url(\"http://127.0.0.1:9/hello\")");
    }

    /// An OCI manifest asked for by tag is kept by its digest too.
    #[test]
    fn fetch_derived_row_is_named_by_digest() {
        let d = Derived {
            prefix: "acme/hello/manifests/".into(),
            kind: CacheKind::File,
        };
        let sha = Digest([0xab; 32]);
        assert_eq!(
            d.path(&sha),
            format!("acme/hello/manifests/sha256:{}", "ab".repeat(32))
        );
    }

    /// Refused is told as nothing to ask, an answer that cannot be used
    /// and an error answered as such; every other failure as no answer.
    /// Their words are their own.
    #[test]
    fn fetch_upstream_errors_as_logged() {
        for (e, kind, words) in [
            (
                UpError::Refused("127.0.0.1 is not reachable from proxy hello".into()),
                Failure::Nowhere,
                "127.0.0.1 is not reachable from proxy hello",
            ),
            (
                UpError::Unreachable("connection refused".into()),
                Failure::Unanswered,
                "connection refused",
            ),
            (UpError::Timeout, Failure::Unanswered, "no answer in time"),
            (
                UpError::Cut("reset after 10 bytes".into()),
                Failure::Unanswered,
                "reset after 10 bytes",
            ),
            (
                UpError::Unusable("token: the reply has no token".into()),
                Failure::Unusable,
                "token: the reply has no token",
            ),
            (
                UpError::Answered(
                    401,
                    "401 Unauthorized: the registry needs credentials".into(),
                ),
                Failure::Answered(401),
                "401 Unauthorized: the registry needs credentials",
            ),
        ] {
            assert_eq!(e.failure(), kind, "{e:?}");
            assert_eq!(e.to_string(), words);
            assert_eq!(Fault::from(e), Fault::Upstream(kind, words.into()));
        }
    }

    /// An upstream given as `Via` is asked through the port: what it was
    /// asked is what it is sent, and its body is read to its end.
    #[tokio::test]
    async fn fetch_via_an_upstream_reads_its_answer() {
        let script = Arc::new(Script::default());
        script.answers.lock().unwrap().extend([
            Ok((200, vec![&b"hel"[..], &b"lo"[..]])),
            Err(UpError::Timeout),
        ]);
        let w = Want::new(
            Key::get(1, 0, "hello/1.0.0.tgz"),
            CacheKind::File,
            From::Via(script.clone()),
            1 << 20,
        );
        let From::Via(up) = &w.from else {
            panic!("{:?}", w.from)
        };
        let mut headers = HeaderMap::new();
        headers.insert(http::header::ACCEPT, "application/json".parse().unwrap());
        let r = up
            .send(UpRequest {
                verb: w.key.verb,
                url: "http://127.0.0.1:9/hello/1.0.0.tgz".into(),
                headers,
            })
            .await
            .unwrap();
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.final_url, "http://127.0.0.1:9/hello/1.0.0.tgz");
        let body: Vec<Bytes> = r.body.map(|c| c.unwrap()).collect().await;
        assert_eq!(body.concat(), b"hello");
        let e = up
            .send(UpRequest {
                verb: Verb::Head,
                url: "http://127.0.0.1:9/hello/1.0.1.tgz".into(),
                headers: HeaderMap::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(e, UpError::Timeout);
        let asked = script.asked.lock().unwrap();
        assert_eq!(asked.len(), 2);
        assert_eq!(asked[0].verb, Verb::Get);
        assert_eq!(asked[0].headers[http::header::ACCEPT], "application/json");
        assert_eq!(asked[1].verb, Verb::Head);
    }

    /// A follower reads its file whole or a range of it, through what
    /// follows the fetch.
    #[tokio::test]
    async fn fetch_follower_reads_whole_or_a_range() {
        let f = || {
            Follower::new(
                Some(11),
                "application/octet-stream".into(),
                "\"1\"".into(),
                String::new(),
                Box::new(Whole(b"hello acme!")),
            )
        };
        let all: Vec<Bytes> = f().body().map(|c| c.unwrap()).collect().await;
        assert_eq!(all.concat(), b"hello acme!");
        let some: Vec<Bytes> = f().range(6, Some(9)).map(|c| c.unwrap()).collect().await;
        assert_eq!(some.concat(), b"acme");
        let tail: Vec<Bytes> = f().range(6, None).map(|c| c.unwrap()).collect().await;
        assert_eq!(tail.concat(), b"acme!");
        let a = Answer::Stream(f());
        assert!(format!("{a:?}").starts_with("Stream(Follower { len: Some(11)"));
    }
}
