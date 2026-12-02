// SPDX-License-Identifier: AGPL-3.0-only

//! Proxy repositories: a public (or other) registry's packages fetched
//! when asked for, and kept.
//!
//! Each format says what a request is: a file (an artifact, the same
//! for good once published: kept until evicted, by hand or for the size
//! limit, unless pinned) or metadata (what changes upstream, as a
//! module's version list: asked for again when older than
//! `metadata_minutes`, with the validators it came with, and served as
//! it was while the upstream is not there). Metadata is asked of the
//! upstream, at paths under its base; a file may come from where that
//! metadata says (npm's tarball URLs, cargo's `dl`, pypi's file links),
//! checked against the digest it gives. Names in `exclude` are never
//! asked for, so the names of your own packages are not looked up in a
//! public registry. Downloads count by package and version, as for
//! hosted repositories.
//!
//! What a proxy asks its upstream goes through the server's fetch
//! coordinator (one fetch of a path at a time, which the requests that
//! want it follow) and the Egress: the upstream's host is reached at the
//! reach of who set it, every other host a document or a redirect names
//! at public reach, and the proxy's upstream secret goes to its
//! upstream's own origin alone (see [`crate::fetch`]).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pkgpod_base::Digest;
use pkgpod_base::addr::{Address, HttpAddr, Use};
use pkgpod_engine::RepoInfo;
use pkgpod_engine::cache::{CacheKind, CacheRow};
use pkgpod_proto::fetch::{
    self, Answer, Fault, Follower, Key, UpError, UpRequest, UpResponse, Verb, Want,
};
use pkgpod_proto::rules::{Doc, Failure, Made, Own, ProxyCx, ProxyRules};
use serde_json::{Value, json};

use crate::serving::{At, percent_encode, status};
use crate::{App, Error, Result, Served};

/// The order a refusal names the formats with proxies in, which is not
/// the registry's: which formats they are is the registry's
/// (`Format::proxy`), and a test holds the two sets the same.
pub(crate) const LISTED: &[&str] = &["go", "maven", "npm", "pypi", "cargo", "oci", "files"];

pub use pkgpod_proto::rules::{Asked, Expect, MAX_FILE, MAX_PEEK};

/// The rules format `format` gives for its proxies: none where this
/// module serves none of its proxies.
fn rules(format: &str) -> Option<&'static dyn ProxyRules> {
    crate::registry::get().proxy_rules(format)
}

/// Whether a proxy of format `format` reads a file server, as its rules
/// say: a directory is the upstream's listing, a file is streamed as it
/// arrives while it is kept, and asked for again once old.
pub(crate) fn file_server(format: &str) -> bool {
    rules(format).is_some_and(|rules| rules.file_server())
}

fn joined(rel: &[String]) -> String {
    rel.iter()
        .map(|s| percent_encode(s))
        .collect::<Vec<_>>()
        .join("/")
}

/// Before a file is fetched: where it is and what it must hash to, as
/// the upstream says (as the format's rules say: Maven's `.sha1` beside
/// it, npm's package document's tarball URL and integrity). False if
/// the upstream has no such file.
async fn prepare(
    app: &Arc<App>,
    r: &RepoInfo,
    up: &Upstream,
    a: &mut Asked,
) -> std::result::Result<bool, Failed> {
    // A file there already needs nothing from the upstream.
    if a.kind == CacheKind::File
        && kept_row(app, r, &a.path)
            .await?
            .is_some_and(|h| h.kind == CacheKind::File)
    {
        return Ok(true);
    }
    match rules(&r.format) {
        Some(rules) => {
            let cx = Cx {
                app,
                r,
                up,
                failed: Mutex::new(None),
            };
            rules.prepare(&cx, a).await.map_err(|why| {
                // The kind of the document's failure, where one failed;
                // else what it says cannot be used.
                let kind = cx.failed.lock().unwrap_or_else(|e| e.into_inner()).take();
                Failed::new(kind.unwrap_or(Failure::Unusable), why)
            })
        }
        None => Ok(true),
    }
}

/// What the rules of a proxy's format may ask of it: its upstream, and
/// the documents it keeps, read as for a request; the kind of failure
/// of the last that could not be read, which the rules are told only
/// the words of.
struct Cx<'a> {
    app: &'a Arc<App>,
    r: &'a RepoInfo,
    up: &'a Upstream,
    failed: Mutex<Option<Failure>>,
}

impl ProxyCx for Cx<'_> {
    fn base(&self) -> &str {
        &self.up.base
    }

    fn doc<'b>(
        &'b self,
        a: &'b Asked,
    ) -> futures_util::future::BoxFuture<'b, std::result::Result<Option<Vec<u8>>, String>> {
        Box::pin(async move {
            let Got::Row(row) = get(self.app, self.r, self.up, a).await.map_err(|e| {
                *self.failed.lock().unwrap_or_else(|e| e.into_inner()) = Some(e.kind);
                e.why
            })?
            else {
                return Ok(None);
            };
            Ok(Some(read_bytes(self.r, &row).await.unwrap_or_default()))
        })
    }

    fn peek<'b>(&'b self, path: &'b str) -> futures_util::future::BoxFuture<'b, Option<String>> {
        Box::pin(async move {
            // What a request for it kept, while it needs no upstream;
            // else asked of the upstream once for all who peek at it
            // meanwhile, and kept nowhere.
            let rel = crate::serving::segments(path)?;
            let a = rules(&self.r.format)?.classify(&rel)?;
            let max = limit(self.r, &a).min(MAX_PEEK);
            let have = kept_row(self.app, self.r, &a.path).await.ok().flatten();
            let now = pkgpod_base::now();
            match have {
                Some(row) if row.kind == CacheKind::Miss && now - row.fetched < self.up.ttl => {
                    return None;
                }
                Some(row)
                    if row.kind == CacheKind::File
                        || (row.kind == CacheKind::Meta && now - row.fetched < self.up.ttl) =>
                {
                    if row.size > max {
                        return None;
                    }
                    return String::from_utf8(read_bytes(self.r, &row).await?).ok();
                }
                _ => {}
            }
            let from = fetch::From::Url(from_of(self.up, &a).ok()?);
            let key = Key::get(self.r.id, self.up.generation, a.path);
            let bytes = self.app.fetch.side(key, from, max).await.ok()??;
            String::from_utf8(bytes.to_vec()).ok()
        })
    }
}

/// A cached document's bytes.
async fn read_bytes(r: &RepoInfo, row: &CacheRow) -> Option<Vec<u8>> {
    let p = r.store().path(row.sha256.as_ref()?);
    tokio::fs::read(p).await.ok()
}

fn hash_file(p: &std::path::Path, e: &Expect) -> std::io::Result<bool> {
    use sha2::Digest as _;
    use std::io::Read;
    let mut f = std::fs::File::open(p)?;
    let mut buf = vec![0u8; 1 << 16];
    match e {
        Expect::Sha1(want) => {
            let mut h = sha1::Sha1::new();
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
            Ok(&got == want)
        }
        Expect::Sha256(want) => {
            let mut h = sha2::Sha256::new();
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
            Ok(&got == want)
        }
        Expect::Sha512(want) => {
            let mut h = sha2::Sha512::new();
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(h.finalize().as_slice() == want.as_slice())
        }
    }
}

/// A proxy's settings.
#[derive(Clone)]
struct Upstream {
    /// Its upstream's address, in its normal form (ending in `/`).
    base: String,
    /// Its upstream's generation, read with it: what is fetched is kept
    /// for it alone.
    generation: i64,
    ttl: i64,
    max: u64,
    exclude: Vec<String>,
}

impl Upstream {
    /// Proxy `r`'s upstream as it is now, read with its generation (so
    /// that what is fetched from it is never kept for another), and its
    /// other settings as `r` has them.
    async fn of(app: &Arc<App>, r: &RepoInfo) -> std::result::Result<Upstream, Failed> {
        let (app2, id) = (app.clone(), r.id);
        let now = tokio::task::spawn_blocking(move || crate::fetch::upstream_now(&app2, id))
            .await
            .map_err(|e| Failed::new(Failure::Here, e.to_string()))??;
        let Some(now) = now else {
            return Err(Failed::new(
                Failure::Nowhere,
                format!("{} was deleted", r.name),
            ));
        };
        let Some(base) = now.upstream else {
            return Err(Failed::new(
                Failure::Nowhere,
                format!("{}: its upstream is not an http(s) address", r.name),
            ));
        };
        let n = |k: &str, d: i64| {
            r.settings
                .get(k)
                .and_then(Value::as_i64)
                .unwrap_or(d)
                .max(0)
        };
        Ok(Upstream {
            base: base.to_string(),
            generation: now.generation,
            ttl: n("metadata_minutes", 30) * 60,
            max: (n("max_mib", 0) as u64) << 20,
            exclude: r.setting_list("exclude"),
        })
    }

    fn excluded(&self, name: &str) -> bool {
        self.exclude.iter().any(|p| match p.strip_suffix('*') {
            Some(pre) => name.starts_with(pre),
            None => name == p,
        })
    }
}

/// Checks a proxy of `format` whose settings are being set: its format
/// has proxies, and takes `upstream` (parsed with the settings, for the
/// format's proxies; `None`: none).
pub fn check_settings(format: &str, upstream: Option<&Address>) -> Result<()> {
    if !crate::registry::get().proxy(format) {
        return Err(Error::Invalid(format!(
            "{format} repositories have no proxies (yet): {}",
            LISTED.join(", ")
        )));
    }
    // What the format refuses itself (a files proxy without upstream:
    // no public default).
    if let Some(rules) = rules(format) {
        rules.check_settings(upstream).map_err(Error::Invalid)?;
    }
    Ok(())
}

/// How long the upstream is waited for when what it is asked for again
/// is kept: then the kept copy is served (shorter than clients' own
/// timeouts, pip's 15 s, and than the connect timeout).
const STALE_WAIT: Duration = Duration::from_secs(5);

/// For how long, after the upstream did not answer in time, what a
/// proxy keeps is served without asking it, so that not every request
/// waits during an outage (or until the late answer comes).
pub(crate) const QUIET_SECS: i64 = 60;

/// Proxies whose upstream did not answer in time, and until when. One
/// that ended is remembered for as long again, so that an upstream slow
/// for a while is told in the log once.
fn quiet() -> &'static Mutex<HashMap<String, i64>> {
    static Q: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    Q.get_or_init(Default::default)
}

/// Marks `name` in `marks` (names, and until when) until [`QUIET_SECS`]
/// from `now`: whether it was not marked, so that what goes on for a
/// while is told in the log once. Each time renews the mark, and one
/// that ended is remembered for as long again, as [`quiet`]'s are.
pub(crate) fn once_a_while(marks: &Mutex<HashMap<String, i64>>, name: &str, now: i64) -> bool {
    let mut m = marks.lock().unwrap();
    m.retain(|_, until| now < *until + QUIET_SECS);
    m.insert(name.to_string(), now + QUIET_SECS).is_none()
}

/// Of one kind of failure of one proxy: until when the next is not
/// logged, and how many were not since the last that was.
#[derive(Default)]
struct Told {
    until: i64,
    untold: u64,
}

/// What kinds of failure of which proxies were logged a moment ago
/// (see [`log_failed`]).
fn failing() -> &'static Mutex<HashMap<(String, Failure), Told>> {
    static F: OnceLock<Mutex<HashMap<(String, Failure), Told>>> = OnceLock::new();
    F.get_or_init(Default::default)
}

/// Whether proxy `repo`'s failure of kind `kind` at `now` is logged,
/// as `marks` say: then how many of its kind were not since the last
/// that was. One each [`QUIET_SECS`] for each proxy and kind, the
/// period counted from the one logged: one not logged does not put the
/// next off, so a failure that goes on is told again each period, and
/// one of another kind at once.
fn tell(
    marks: &Mutex<HashMap<(String, Failure), Told>>,
    repo: &str,
    kind: Failure,
    now: i64,
) -> Option<u64> {
    let mut m = marks.lock().unwrap_or_else(|e| e.into_inner());
    // Over, and nothing left to tell: as if never logged. A count not
    // told yet stays, for the next line of its kind.
    m.retain(|_, t| now < t.until || t.untold > 0);
    let t = m.entry((repo.to_string(), kind)).or_default();
    if now < t.until {
        t.untold += 1;
        return None;
    }
    t.until = now + QUIET_SECS;
    Some(std::mem::take(&mut t.untold))
}

/// Logs that proxy `repo`'s upstream could not be asked, and why
/// (`why`, which may name its address; of kind `kind`), control
/// characters escaped: the operator's, once a while for each proxy
/// and kind ([`tell`]), as any caller who may read it can make it fail
/// again, with how many of its kind were not logged since the last.
/// An OCI proxy's are logged here too.
pub(crate) fn log_failed(repo: &str, kind: Failure, why: &str) {
    let Some(untold) = tell(failing(), repo, kind, pkgpod_base::now()) else {
        return;
    };
    let more = match untold {
        0 => String::new(),
        n => format!(" ({n} more of its kind not logged since the last)"),
    };
    tracing::warn!(
        "{repo}: its upstream could not be asked: {}{more}",
        why.escape_debug()
    );
}

/// Proxy `repo`'s answer where its upstream could not be asked (not
/// there, an error, or what it sent could not be used: `why`, of kind
/// `kind`): its own 502, `<proxy>: its upstream could not be asked`,
/// one text for every failure and every caller, as a group's is. It
/// names no address, which only those who may write the proxy are
/// shown ([`crate::serving::sees_upstream`]); why is logged
/// ([`log_failed`]).
pub(crate) fn upstream_failed(repo: &str, kind: Failure, why: &str) -> Response {
    log_failed(repo, kind, why);
    text(
        StatusCode::BAD_GATEWAY,
        format!("{repo}: its upstream could not be asked"),
    )
}

/// Why a proxy's upstream could not be asked for something: the kind
/// of failure, which its log is told by, and the words.
#[derive(Debug)]
struct Failed {
    kind: Failure,
    why: String,
}

impl Failed {
    fn new(kind: Failure, why: impl Into<String>) -> Failed {
        Failed {
            kind,
            why: why.into(),
        }
    }

    /// Proxy `repo`'s 502 for it ([`upstream_failed`]).
    fn answer(&self, repo: &str) -> Response {
        upstream_failed(repo, self.kind, &self.why)
    }
}

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

/// What failed here: storing or recording what the upstream sent.
impl From<Error> for Failed {
    fn from(e: Error) -> Failed {
        Failed::new(Failure::Here, e.to_string())
    }
}

impl From<pkgpod_engine::Error> for Failed {
    fn from(e: pkgpod_engine::Error) -> Failed {
        Error::from(e).into()
    }
}

/// What the fetch coordinator answered: the upstream's failure, or the
/// server's (logged where it failed).
impl From<Fault> for Failed {
    fn from(f: Fault) -> Failed {
        match f {
            Fault::Upstream(kind, why) => Failed::new(kind, why),
            Fault::Here(f) => Failed::new(Failure::Here, f.to_string()),
        }
    }
}

/// What proxies asked their upstream again for and still wait for,
/// after [`STALE_WAIT`]: by repository and path.
fn late() -> &'static Mutex<HashSet<(String, String)>> {
    static L: OnceLock<Mutex<HashSet<(String, String)>>> = OnceLock::new();
    L.get_or_init(Default::default)
}

/// Whether what proxy `repo` keeps at `path` is served without asking
/// its upstream: it did not answer in time a moment ago, or is still
/// answering an earlier request for it.
pub(crate) fn is_quiet(repo: &str, path: &str) -> bool {
    let now = pkgpod_base::now();
    quiet()
        .lock()
        .unwrap()
        .get(repo)
        .is_some_and(|until| now < *until)
        || late()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&(repo.to_string(), path.to_string()))
}

/// `f`, the upstream asked again for what proxy `repo` keeps at `path`,
/// run as a task of its own and waited for [`STALE_WAIT`] at most:
/// `None` when it did not answer in time. `repo` is then quiet for
/// [`QUIET_SECS`], and `f` goes on: `then` gets what it brings in that
/// time, to keep it in what is left of it (so a slow upstream still
/// renews what is kept), and says whether the upstream answered, which
/// ends the quiet.
pub(crate) async fn waited<T, F>(
    repo: &str,
    path: &str,
    f: impl std::future::Future<Output = T> + Send + 'static,
    then: impl FnOnce(T) -> F + Send + 'static,
) -> Option<T>
where
    T: Send + 'static,
    F: std::future::Future<Output = bool> + Send,
{
    let mut task = tokio::spawn(f);
    if let Ok(done) = tokio::time::timeout(STALE_WAIT, &mut task).await {
        return done.ok();
    }
    if once_a_while(quiet(), repo, pkgpod_base::now()) {
        tracing::warn!(
            "{repo}: the upstream did not answer in {} s; what is kept is served meanwhile",
            STALE_WAIT.as_secs()
        );
    }
    /// The path off [`late`] however the task ends.
    struct Late((String, String));
    impl Drop for Late {
        fn drop(&mut self) {
            late()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.0);
        }
    }
    let key = (repo.to_string(), path.to_string());
    if !late()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key.clone())
    {
        // Asked for by another request a moment before: that one keeps
        // what comes.
        task.abort();
        return None;
    }
    let (held, repo) = (Late(key), repo.to_string());
    tokio::spawn(async move {
        // The path is held while its answer is waited for and kept, a
        // minute at most (an image's fetch may take an hour to fail, a
        // large file's body as long to come): then it is asked again,
        // and what this one brings later is not kept, nor read on.
        let wait = Duration::from_secs(QUIET_SECS as u64);
        let stop = task.abort_handle();
        let answered = tokio::time::timeout(wait, async move {
            match task.await {
                Ok(v) => then(v).await,
                Err(_) => false,
            }
        })
        .await
        .unwrap_or_else(|_| {
            stop.abort();
            false
        });
        drop(held);
        if answered {
            // Slow, but there: asked again from now on.
            let now = pkgpod_base::now();
            if let Some(until) = quiet().lock().unwrap().get_mut(&repo) {
                *until = (*until).min(now);
            }
        }
    });
    None
}

/// Held while a fetched row is kept, and while a proxy's rows are
/// forgotten for another upstream: a fetch from the old one never
/// lands in between.
static KEEPING: Mutex<()> = Mutex::new(());

/// Keeps `row`, fetched for proxy `r` as it was when the fetch began,
/// unless its upstream changed since: what the old one sent late is
/// not kept once the new one is to be asked (it would be served from
/// then on). Nor is it kept over a row kept after `began`, when the
/// fetch began (given for one that may answer late): that one is what
/// a later request was sent, and an upstream may answer an earlier one
/// later, with older content (a node lagging behind a balancer).
/// Whether it was kept.
pub(crate) fn keep(app: &App, r: &RepoInfo, row: &CacheRow, began: Option<i64>) -> Result<bool> {
    let _k = KEEPING.lock().unwrap_or_else(|e| e.into_inner());
    if app.engine.repo(&r.name)?.setting_str("upstream") != r.setting_str("upstream")
        || kept_since(app, r, &row.path, began)?
    {
        return Ok(false);
    }
    app.engine.cache_put(&r.name, row)?;
    Ok(true)
}

/// Whether a row was kept at `path` after `began`, in a later second
/// (one of the same second may be the row the fetch was sent for: a
/// caller that knows it is not gives the second before).
fn kept_since(app: &App, r: &RepoInfo, path: &str, began: Option<i64>) -> Result<bool> {
    let Some(began) = began else {
        return Ok(false);
    };
    Ok(app
        .engine
        .cache_get(&r.name, path)?
        .is_some_and(|row| row.fetched > began))
}

/// What is kept at `path` is fresh again (the upstream said it had not
/// changed), unless a row was kept there after `began`, as for [`keep`].
fn renew(app: &App, r: &RepoInfo, path: &str, began: Option<i64>) -> Result<()> {
    let _k = KEEPING.lock().unwrap_or_else(|e| e.into_inner());
    if !kept_since(app, r, path, began)? {
        app.engine.cache_fresh(&r.name, path)?;
    }
    Ok(())
}

/// Forgets all a proxy keeps (its upstream changed); how many rows.
pub(crate) fn forget_all(app: &App, repo: &str) -> Result<usize> {
    let _k = KEEPING.lock().unwrap_or_else(|e| e.into_inner());
    let paths: Vec<String> = app
        .engine
        .cache_list(repo, "", i64::MAX as usize)?
        .into_iter()
        .map(|row| row.path)
        .collect();
    Ok(app.engine.cache_evict(repo, &paths)?)
}

/// Fetched, or what was there before.
enum Got {
    Row(Box<CacheRow>),
    /// The upstream has nothing there.
    Missing,
    /// A file server's directory is elsewhere (its address, followed):
    /// not kept, as the client should go there.
    Moved(String),
}

/// Whether the upstream answered for what it has (it or a gateway in
/// front failing is no answer): a late one that did ends the quiet.
fn answered(sent: &std::result::Result<UpResponse, UpError>) -> bool {
    sent.as_ref().is_ok_and(|resp| {
        let st = resp.status;
        st.is_success() || matches!(st.as_u16(), 304 | 404 | 410)
    })
}

/// What is asked for again when old: metadata, and a file server's
/// files.
fn renews(r: &RepoInfo, row: &CacheRow) -> bool {
    row.kind == CacheKind::Meta || (file_server(&r.format) && row.kind == CacheKind::File)
}

/// The most proxy `r` fetches for `a`, as its format's rules say.
fn limit(r: &RepoInfo, a: &Asked) -> u64 {
    rules(&r.format).map_or_else(|| pkgpod_proto::rules::limit_of(a.kind), |x| x.limit(a))
}

/// What proxy `r` keeps at `path` from its upstream now.
async fn kept_row(
    app: &Arc<App>,
    r: &RepoInfo,
    path: &str,
) -> std::result::Result<Option<CacheRow>, Failed> {
    let (app2, id, path) = (app.clone(), r.id, path.to_string());
    let row = tokio::task::spawn_blocking(move || app2.engine.cache_row(id, &path))
        .await
        .map_err(|e| Failed::new(Failure::Here, e.to_string()))??;
    Ok(row)
}

/// Where `a` is asked: the URL its upstream's metadata named, or its
/// path under the upstream's base, read as a URL a document names
/// (`Use::Named`): what is not one is asked nowhere.
fn from_of(up: &Upstream, a: &Asked) -> std::result::Result<HttpAddr, Failed> {
    let text = a
        .url
        .clone()
        .unwrap_or_else(|| format!("{}{}", up.base, a.path));
    match Address::parse(&text, Use::Named) {
        Ok(Address::Http(h)) => Ok(h),
        Ok(_) => Err(Failed::new(Failure::Nowhere, "not an http(s) address")),
        Err(e) => Err(Failed::new(Failure::Nowhere, format!("a URL to ask: {e}"))),
    }
}

/// The cache row for `a`, fetched from the upstream when it is not
/// there (or, for metadata, too old), at most as large as its format's
/// rules say ([`limit`]): past that the fetch fails, and nothing is
/// kept.
async fn get(
    app: &Arc<App>,
    r: &RepoInfo,
    up: &Upstream,
    a: &Asked,
) -> std::result::Result<Got, Failed> {
    let from = from_of(up, a)?;
    let mut want = Want::new(
        Key::get(r.id, up.generation, a.path.clone()),
        a.kind,
        fetch::From::Url(from),
        limit(r, a),
    );
    want.renewable = file_server(&r.format);
    want.ttl = up.ttl;
    want.have = kept_row(app, r, &a.path).await?;
    // What to ask the upstream for a document in, as the format's
    // rules say (pypi's JSON).
    want.accept = rules(&r.format).and_then(|x| x.accept(a));
    want.expect = a.expect.clone();
    // A file server's directory without its slash is moved, for the
    // client to follow.
    want.moves = file_server(&r.format) && a.kind == CacheKind::Meta;
    want.name = a.name.clone();
    want.version = a.version.clone();
    match app.fetch.lookup(want).await {
        Answer::Fresh(row) | Answer::Stale(row) => Ok(Got::Row(Box::new(row))),
        Answer::Stream(f) => {
            let row = whole(a, f).await?;
            if up.max > 0 {
                let (app2, name, max) = (app.clone(), r.name.clone(), up.max);
                let _ =
                    tokio::task::spawn_blocking(move || app2.engine.cache_shrink(&name, max)).await;
            }
            Ok(Got::Row(Box::new(row)))
        }
        Answer::Missing => Ok(Got::Missing),
        Answer::Moved(to) => Ok(Got::Moved(to)),
        Answer::Failed(f) => Err(f.into()),
    }
}

/// A file the coordinator fetches for `a`, followed to its end: its
/// row, as it is served from the store (its bytes are there once its
/// follower ends cleanly, kept or not: a later fetch's row kept first,
/// or its upstream changed meanwhile, as it was asked of the old one).
async fn whole(a: &Asked, f: Follower) -> std::result::Result<CacheRow, Failed> {
    use futures_util::StreamExt;
    use sha2::Digest as _;
    let (content_type, etag, last_modified) = (
        f.content_type.clone(),
        f.etag.clone(),
        f.last_modified.clone(),
    );
    let mut body = f.body();
    let mut sha = sha2::Sha256::new();
    let mut size = 0u64;
    while let Some(chunk) = body.next().await {
        let chunk = chunk.map_err(|e| match crate::fetch::Broken::of(&e) {
            Some(f) => Failed::from(f.clone()),
            None => Failed::new(Failure::Unanswered, e.to_string()),
        })?;
        sha.update(&chunk);
        size += chunk.len() as u64;
    }
    let now = pkgpod_base::now();
    Ok(CacheRow {
        path: a.path.clone(),
        kind: a.kind,
        sha256: Some(Digest(sha.finalize().into())),
        size,
        content_type,
        etag,
        last_modified,
        fetched: now,
        used: now,
        pinned: false,
        name: a.name.clone(),
        version: a.version.clone(),
    })
}

/// What the upstream sent for a file server's file `a` at `url`
/// (`have`: what was kept), asked for at `began`, kept if it is at most
/// `max` bytes, when no client waits for it any more.
#[allow(clippy::too_many_arguments)]
async fn got(
    app: &Arc<App>,
    r: &RepoInfo,
    up: &Upstream,
    a: &Asked,
    have: Option<CacheRow>,
    url: &str,
    sent: std::result::Result<UpResponse, UpError>,
    began: i64,
    max: u64,
) -> std::result::Result<Got, Failed> {
    let now = pkgpod_base::now();
    let resp = match sent {
        Ok(r) => r,
        Err(e) => {
            // Not there: the metadata as it was.
            return match have {
                Some(row) if renews(r, &row) => Ok(Got::Row(Box::new(row))),
                _ => Err(Failed::new(e.failure(), format!("{url}: {e}"))),
            };
        }
    };
    let st = resp.status;
    // A row of the second the fetch began in was kept since too, unless
    // the one it was sent for is of that second.
    let since = match &have {
        Some(row) if row.fetched >= began => began,
        _ => began - 1,
    };
    let put = |row: CacheRow| {
        let (app2, r2) = (app.clone(), r.clone());
        tokio::task::spawn_blocking(move || keep(&app2, &r2, &row, Some(since)))
    };
    if st == StatusCode::NOT_MODIFIED
        && let Some(row) = have.clone().filter(|row| renews(r, row))
    {
        let (app2, r2, path) = (app.clone(), r.clone(), a.path.clone());
        let _ = tokio::task::spawn_blocking(move || renew(&app2, &r2, &path, Some(since))).await;
        return Ok(Got::Row(Box::new(row)));
    }
    if st == StatusCode::NOT_FOUND || st == StatusCode::GONE {
        let _ = put(CacheRow {
            path: a.path.clone(),
            kind: CacheKind::Miss,
            sha256: None,
            size: 0,
            content_type: String::new(),
            etag: String::new(),
            last_modified: String::new(),
            fetched: now,
            used: now,
            pinned: false,
            name: a.name.clone(),
            version: String::new(),
        })
        .await;
        return Ok(Got::Missing);
    }
    if !st.is_success() {
        return match have {
            Some(row) if renews(r, &row) => Ok(Got::Row(Box::new(row))),
            _ => Err(Failed::new(
                Failure::Answered(st.as_u16()),
                format!("the upstream answered {st} for {url}"),
            )),
        };
    }
    let h = |k: header::HeaderName| header_str(&resp.headers, k);
    let (etag, lm, ct) = (
        h(header::ETAG),
        h(header::LAST_MODIFIED),
        h(header::CONTENT_TYPE),
    );
    // Larger than is fetched, as its length says or as it comes: read
    // no further, and nothing kept.
    let large = || {
        Failed::new(
            Failure::Unusable,
            format!("{url} is larger than {max} bytes"),
        )
    };
    if length_of(&resp.headers).is_some_and(|n| n > max) {
        return Err(large());
    }
    // Cut off by the upstream, or not stored here.
    let cut = std::sync::atomic::AtomicBool::new(false);
    let body = futures_util::TryStreamExt::inspect_err(resp.body, |_| {
        cut.store(true, std::sync::atomic::Ordering::Relaxed)
    });
    let (sha, size) = crate::serving::stream_to_store(r.store(), body, max)
        .await
        .map_err(
            |e| match (cut.load(std::sync::atomic::Ordering::Relaxed), e) {
                (true, e) => Failed::new(Failure::Unanswered, e.to_string()),
                (false, pkgpod_proto::StoreError::TooLarge(_)) => large(),
                (false, e) => Error::from(e).into(),
            },
        )?;
    if let Some(want) = a.expect.clone() {
        let p = r.store().path(&sha);
        let ok = tokio::task::spawn_blocking(move || hash_file(&p, &want))
            .await
            .map_err(|e| Error::Invalid(e.to_string()))?
            .map_err(|e| Error::Invalid(e.to_string()))?;
        if !ok {
            // Not kept: the stored blob goes at the next collection.
            return Err(Failed::new(
                Failure::Digest,
                format!(
                    "{url}: its digest is not the one the upstream's metadata gives (SHA-1 or integrity)"
                ),
            ));
        }
    }
    let row = CacheRow {
        path: a.path.clone(),
        kind: a.kind,
        sha256: Some(sha),
        size,
        content_type: ct,
        etag,
        last_modified: lm,
        fetched: now,
        used: now,
        pinned: have.as_ref().is_some_and(|r| r.pinned),
        name: a.name.clone(),
        version: a.version.clone(),
    };
    put(row.clone())
        .await
        .map_err(|e| Error::Invalid(e.to_string()))??;
    if a.kind == CacheKind::File && up.max > 0 {
        let (app2, name, max) = (app.clone(), r.name.clone(), up.max);
        let _ = tokio::task::spawn_blocking(move || app2.engine.cache_shrink(&name, max)).await;
    }
    Ok(Got::Row(Box::new(row)))
}

/// The value of header `k` of `hs`, or nothing.
fn header_str(hs: &HeaderMap, k: header::HeaderName) -> String {
    hs.get(k)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

/// The length an answer's headers `hs` say, if they say one.
fn length_of(hs: &HeaderMap) -> Option<u64> {
    hs.get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok())
}

/// Whether a proxy has a package, as a group asks.
pub enum Has {
    Yes,
    No,
    /// The upstream could not say (not there, or an error): the group
    /// answers 502 (and logs this) rather than ask a later member, whose
    /// package of the same name is not the one meant.
    Failed(String),
}

/// Whether the upstream has package `name` (for groups): its metadata,
/// as cached; never asked for an excluded name.
pub async fn has_name(app: &Arc<App>, m: &Served, name: &str) -> Has {
    let up = match Upstream::of(app, &m.repo).await {
        Ok(u) => u,
        Err(e) => return Has::Failed(e.to_string()),
    };
    // The metadata that says whether the upstream has it, as the
    // format's rules say.
    let own = rules(&m.repo.format);
    let Some(path) = own.and_then(|x| x.name_doc(name)) else {
        return Has::No;
    };
    // The name the proxy (and its exclude list) knows it by, as its
    // format's rules say (Maven's groupId:artifactId of a directory).
    let Some(name) = own.and_then(|x| x.proxy_name(name)) else {
        return Has::No;
    };
    if up.excluded(&name) {
        return Has::No;
    }
    let mut a = Asked {
        path,
        kind: CacheKind::Meta,
        name,
        version: String::new(),
        count: false,
        url: None,
        expect: None,
    };
    // Where the upstream has it, as for a request to the proxy itself
    // (pypi and cargo metadata is not at the path under the base).
    match prepare(app, &m.repo, &up, &mut a).await {
        Ok(true) => {}
        Ok(false) => return Has::No,
        Err(e) => return Has::Failed(e.to_string()),
    }
    match get(app, &m.repo, &up, &a).await {
        Ok(Got::Row(_)) => Has::Yes,
        Ok(Got::Missing | Got::Moved(_)) => Has::No,
        Err(e) => Has::Failed(e.to_string()),
    }
}

/// A request to proxy `at`, which its route's rights let on (see
/// [`crate::serving::serve_repo`]): a read by a caller with a role.
/// Every write is refused before, read through, in the proxy's own
/// words, the same to every caller who may read it, as a group's (its
/// upstream's address is not told to all who may read it), after an
/// anonymous one is asked to log in.
pub(crate) async fn serve(app: Arc<App>, at: At, req: Request) -> Response {
    let r = at.served.repo.clone();
    // What it has not, in its format's words (npm's JSON at an npm
    // proxy).
    let lost = || crate::serving::not_found_in(&app, &r);
    let method = req.method().clone();
    if method != Method::GET && method != Method::HEAD {
        // Never a write here, which the gate refuses: none is answered
        // as a read. Its body read first: else the connection is closed
        // under a client still sending it.
        let refused = crate::serving::read_through_in(&app, &r);
        return crate::serving::drained(req, refused).await;
    }
    if file_server(&r.format) {
        return files_serve(app, at, req).await;
    }
    if at.rel.is_empty() {
        // The same to every caller: it names no upstream, which only
        // those who may write the proxy are shown.
        return crate::serving::client_note(
            StatusCode::OK,
            format!(
                "{}: a proxy: what is not here yet is fetched from its upstream when first asked for, then kept.\n\nIts cache is listed in pkgpod's console.\n",
                r.name
            ),
        );
    }
    // Its own document, as its format's rules make it, asked of no
    // upstream (cargo's config.json, as a group's: crates through here,
    // and the api here, where cargo logs in; a publish there is refused
    // above). It asks a caller to say who it is unless it is public.
    if let Some(own) = rules(&r.format)
        && own.is_own(&at.rel)
    {
        let base = crate::serving::client_base(at.route.as_ref(), &at.host, &at.base, &req);
        let o = Own {
            base: &base,
            auth: !pkgpod_proto::Visibility::of(&r).is_public(),
            headers: req.headers(),
            head: method == Method::HEAD,
        };
        return match own.own(&at.rel, o) {
            Some(res) => res.map(Body::new),
            None => lost(),
        };
    }
    // A request the format answers before its upstream is asked (pypi's
    // project page by a name not normalized: there, as at a hosted
    // repository, PEP 503).
    if let Some(to) = rules(&r.format).and_then(|x| x.redirect(&at.rel, &at.raw_path)) {
        return to.map(Body::new);
    }
    // A request read from another path's document, as the format says
    // (npm's dist-tags of a package are its packument's), is read as
    // that is (kept, renewed, never asked for an excluded name).
    let own = rules(&r.format);
    let view = own.and_then(|own| own.view(&at.rel));
    let Some(mut a) = own.and_then(|own| own.classify(view.unwrap_or(&at.rel))) else {
        return lost();
    };
    let up = match Upstream::of(&app, &r).await {
        Ok(u) => u,
        Err(e) => return e.answer(&r.name),
    };
    if up.excluded(&a.name) {
        return lost();
    }
    match prepare(&app, &r, &up, &mut a).await {
        Ok(true) => {}
        Ok(false) => return lost(),
        Err(e) => return e.answer(&r.name),
    }
    let row = match get(&app, &r, &up, &a).await {
        Ok(Got::Row(row)) => row,
        Ok(Got::Missing | Got::Moved(_)) => return lost(),
        Err(e) => return e.answer(&r.name),
    };
    let Some(sha) = row.sha256 else {
        return lost();
    };
    if let Some(own) = own
        && own.makes(&a)
    {
        let base = crate::serving::client_base(at.route.as_ref(), &at.host, &at.base, &req);
        let bytes = tokio::fs::read(r.store().path(&sha))
            .await
            .unwrap_or_default();
        let doc = Doc {
            bytes: &bytes,
            view: view.is_some(),
            base: &base,
            headers: req.headers(),
            head: method == Method::HEAD,
        };
        let made = match own.make(&a, doc) {
            Made::Unreadable(words) => return upstream_failed(&r.name, Failure::Unusable, words),
            made => made,
        };
        // Read, as a file served from here is.
        used(&app, &r.name, &a.path);
        return match made {
            Made::Reply(res) => res.map(Body::new),
            _ => lost(),
        };
    }
    let counts = crate::serving::stats::counts(req.method(), req.headers());
    let file = r.store().path(&sha);
    let name = at.rel.last().cloned().unwrap_or_default();
    let class = crate::serving::upstream_class(&r.format, &name, a.kind == CacheKind::Meta);
    let mut resp = crate::serving::serve_kept(&file, &sha, &name, None, class, req).await;
    kept_type(&mut resp, &row);
    if a.count {
        app.stats.named(counts, &resp, &r, &a.name, &a.version);
    }
    used(&app, &r.name, &a.path);
    resp
}

/// The type cache row `row` keeps for its file, on `resp`, an answer
/// of that file from the store: not on a 304, which has no body and so
/// none of a body's headers (RFC 9110 15.4.5), as the store's own 304
/// has none. A group relays it as it is.
fn kept_type(resp: &mut Response, row: &CacheRow) {
    if resp.status() == StatusCode::NOT_MODIFIED || row.content_type.is_empty() {
        return;
    }
    if let Ok(v) = HeaderValue::from_str(&row.content_type) {
        resp.headers_mut().insert(header::CONTENT_TYPE, v);
    }
}

/// Notes that `repo`'s cache row at `path` was served now, without
/// holding up the answer (the marks are written together later): the
/// cache's last use, which the console shows and evictions go by.
fn used(app: &Arc<App>, repo: &str, path: &str) {
    let (app2, name, path) = (app.clone(), repo.to_string(), path.to_string());
    tokio::spawn(async move {
        let _ = tokio::task::spawn_blocking(move || app2.engine.cache_used(&name, &path)).await;
    });
}

/// A prefetch's state for a path the server refuses as a request's.
const REFUSED_PATH: &str = "not a path: '.', '..', a NUL, a backslash or bytes not UTF-8 in it";

/// Fetches what `paths` name now (as a client asking would), so they are
/// there when the upstream is not; returns what each came to.
pub async fn prefetch(app: &Arc<App>, r: &RepoInfo, paths: &[String]) -> Result<Vec<Value>> {
    let up = match Upstream::of(app, r).await {
        Ok(up) => up,
        // Nothing to ask (deleted, or no address): each path says so.
        Err(e) => {
            let failed = |p: &String| json!({"path": p, "state": format!("failed: {e}")});
            return Ok(paths.iter().map(failed).collect());
        }
    };
    let mut out = Vec::new();
    for p in paths {
        // As a request's path is read: an encoded slash separates, and
        // what the server refuses to read is not asked for here either.
        let Some(rel) = crate::serving::segments(p) else {
            out.push(json!({"path": p, "state": REFUSED_PATH}));
            continue;
        };
        let Some(mut a) = rules(&r.format).and_then(|x| x.classify(&rel)) else {
            out.push(json!({"path": p, "state": "not a file or document of this format"}));
            continue;
        };
        if up.excluded(&a.name) {
            out.push(json!({"path": p, "state": "excluded"}));
            continue;
        }
        match prepare(app, r, &up, &mut a).await {
            Ok(true) => {}
            Ok(false) => {
                out.push(json!({"path": p, "state": "not upstream"}));
                continue;
            }
            Err(e) => {
                out.push(json!({"path": p, "state": format!("failed: {e}")}));
                continue;
            }
        }
        let state = match get(app, r, &up, &a).await {
            Ok(Got::Row(row)) => format!("cached ({} bytes)", row.size),
            Ok(Got::Missing) => "not upstream".to_string(),
            Ok(Got::Moved(to)) => format!("moved upstream to {to}"),
            Err(e) => format!("failed: {e}"),
        };
        out.push(json!({"path": a.path, "state": state}));
    }
    Ok(out)
}

fn text(st: StatusCode, m: String) -> Response {
    let mut r = Response::new(Body::from(format!("{m}\n")));
    *r.status_mut() = st;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

/// A cache row as the API shows it.
pub fn row_json(r: &CacheRow) -> Value {
    json!({
        "path": r.path, "kind": r.kind, "size": r.size,
        "sha256": r.sha256.as_ref().map(Digest::hex),
        "fetched": r.fetched, "used": r.used, "pinned": r.pinned,
        "name": r.name, "version": r.version,
    })
}

// ---- files: a proxy of any file server ----

/// A files proxy: a directory is the upstream's listing, as pkgpod lists
/// it; a file is served from the cache when it is there and fresh (or
/// the upstream says it has not changed), and otherwise streamed to the
/// client as it arrives while it is kept, so a large image does not
/// keep the client waiting until it is all here.
async fn files_serve(app: Arc<App>, at: At, req: Request) -> Response {
    let r = at.served.repo.clone();
    let up = match Upstream::of(&app, &r).await {
        Ok(u) => u,
        Err(e) => return e.answer(&r.name),
    };
    let head = req.method() == Method::HEAD;
    if at.rel.is_empty() || at.raw_path.ends_with('/') {
        let query = req.uri().query().unwrap_or("");
        return files_listing(&app, &r, &up, &at, query, head).await;
    }
    let Some(a) = rules(&r.format).and_then(|x| x.classify(&at.rel)) else {
        return status(StatusCode::NOT_FOUND);
    };
    if up.excluded(&a.name) {
        return status(StatusCode::NOT_FOUND);
    }
    // Being fetched for another client: this one reads the same file.
    let key = (r.name.clone(), a.path.clone());
    if req.method() != Method::HEAD
        && let Some(f) = flights::current(&key)
    {
        return follow(&app, &r, &up, &a, f, req).await;
    }
    let have = {
        let (app2, name, path) = (app.clone(), r.name.clone(), a.path.clone());
        tokio::task::spawn_blocking(move || app2.engine.cache_get(&name, &path))
            .await
            .ok()
            .and_then(|r| r.ok())
            .flatten()
            .filter(|row| row.kind == CacheKind::File)
    };
    let fresh = have
        .as_ref()
        .is_some_and(|row| pkgpod_base::now() - row.fetched < up.ttl);
    // Kept and fresh, a part of a file not here yet (fetched whole
    // first), or a HEAD of what is kept: as any proxy serves.
    let ranged = req.headers().contains_key(header::RANGE);
    if fresh || (ranged && have.is_none()) || (head && have.is_some()) {
        return files_cached(&app, &r, &up, &a, req).await;
    }
    let url = match from_of(&up, &a) {
        Ok(addr) => addr.to_string(),
        Err(e) => return e.answer(&r.name),
    };
    // Asked as the proxy's flights ask: held to its reach, its secret
    // sent to its upstream's origin alone.
    let port = match app.fetch.upstream(r.id, up.generation).await {
        Ok(p) => p,
        Err(f) => return Failed::from(f).answer(&r.name),
    };
    if head {
        // Not kept: what the upstream says of it, nothing fetched.
        let ask = UpRequest {
            verb: Verb::Head,
            url: url.clone(),
            headers: HeaderMap::new(),
        };
        return match port.send(ask).await {
            Ok(resp) if resp.status.is_success() => {
                // The headers its GET, streamed through, then has. Its
                // length as the upstream's Content-Length says it (the
                // answer to a HEAD has no body to measure), or none, as
                // that GET then says none: a body of no known size,
                // never sent to a HEAD, where an empty one would say 0.
                let h = |k: header::HeaderName| header_str(&resp.headers, k);
                let length = h(header::CONTENT_LENGTH).parse::<u64>().ok();
                let none = futures_util::stream::empty::<std::io::Result<axum::body::Bytes>>();
                let mut out = Response::new(Body::from_stream(none));
                let (ct, lm) = (h(header::CONTENT_TYPE), h(header::LAST_MODIFIED));
                streamed_headers(out.headers_mut(), length, &ct, &lm);
                out
            }
            Ok(resp) if matches!(resp.status.as_u16(), 404 | 410) => status(StatusCode::NOT_FOUND),
            Ok(resp) => upstream_failed(
                &r.name,
                Failure::Answered(resp.status.as_u16()),
                &format!("the upstream answered {} for {url}", resp.status),
            ),
            Err(e) => upstream_failed(&r.name, e.failure(), &format!("{url}: {e}")),
        };
    }
    // While the upstream did not answer in time: what is kept, without
    // asking it.
    if have.is_some() && is_quiet(&r.name, &a.path) {
        return files_kept(&app, &r, &a, have, req).await;
    }
    // The first to fetch it leads; one that came a moment later follows.
    let lead = match flights::claim(&key) {
        flights::Claim::Follow(f) => return follow(&app, &r, &up, &a, f, req).await,
        flights::Claim::Lead(l) => Some(l),
    };
    let began = pkgpod_base::now();
    let mut headers = HeaderMap::new();
    if let Some(row) = &have {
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
    let q = port.send(UpRequest {
        verb: Verb::Get,
        url: url.clone(),
        headers,
    });
    let sent = match &have {
        // A copy to serve: not waited for long (what comes later is
        // still kept). With no client to stream it to, as metadata is:
        // not modified, fresh again; gone; changed, read whole into the
        // store, and not read on once it cannot be kept (larger than a
        // file is kept, or the store refusing it).
        Some(_) => {
            let (app2, r2, up2, a2) = (app.clone(), r.clone(), up.clone(), a.clone());
            let (have2, url2) = (have.clone(), url.clone());
            let then = move |sent: std::result::Result<UpResponse, UpError>| async move {
                let answered = answered(&sent);
                let max = limit(&r2, &a2);
                let _ = got(&app2, &r2, &up2, &a2, have2, &url2, sent, began, max).await;
                answered
            };
            match waited(&r.name, &a.path, q, then).await {
                Some(sent) => sent,
                None => return files_kept(&app, &r, &a, have, req).await,
            }
        }
        None => q.await,
    };
    let resp = match sent {
        Ok(resp) => resp,
        // Not there: what is kept, as it was.
        Err(_) if have.is_some() => return files_kept(&app, &r, &a, have, req).await,
        Err(e) => {
            return upstream_failed(&r.name, e.failure(), &format!("{url}: {e}"));
        }
    };
    let st = resp.status;
    if st == StatusCode::NOT_MODIFIED && have.is_some() {
        let (app2, name, path) = (app.clone(), r.name.clone(), a.path.clone());
        let _ = tokio::task::spawn_blocking(move || app2.engine.cache_fresh(&name, &path)).await;
        return files_kept(&app, &r, &a, have, req).await;
    }
    if st == StatusCode::NOT_FOUND || st == StatusCode::GONE {
        // Gone upstream: so here, from now on.
        files_gone(&app, &r, &a).await;
        return status(StatusCode::NOT_FOUND);
    }
    if !st.is_success() {
        if have.is_some() {
            return files_kept(&app, &r, &a, have, req).await;
        }
        return upstream_failed(
            &r.name,
            Failure::Answered(st.as_u16()),
            &format!("the upstream answered {st} for {url}"),
        );
    }
    if ranged {
        // Changed upstream, and a part asked for: fetched whole first.
        return files_cached(&app, &r, &up, &a, req).await;
    }
    let counts = crate::serving::stats::counts(req.method(), req.headers());
    let resp = files_stream(
        &app,
        &r,
        &up,
        &a,
        have.is_some_and(|h| h.pinned),
        resp,
        lead,
    )
    .await;
    app.stats.named(counts, &resp, &r, &a.name, "");
    resp
}

/// Keeps that the upstream has nothing at `a` (404, 410).
async fn files_gone(app: &Arc<App>, r: &RepoInfo, a: &Asked) {
    let now = pkgpod_base::now();
    let row = CacheRow {
        path: a.path.clone(),
        kind: CacheKind::Miss,
        sha256: None,
        size: 0,
        content_type: String::new(),
        etag: String::new(),
        last_modified: String::new(),
        fetched: now,
        used: now,
        pinned: false,
        name: a.name.clone(),
        version: String::new(),
    };
    let (app2, r2) = (app.clone(), r.clone());
    let _ = tokio::task::spawn_blocking(move || keep(&app2, &r2, &row, None)).await;
}

/// Serves a file another request is fetching: from the file as it
/// grows, or (once it is kept, or when that fetch failed) as any.
async fn follow(
    app: &Arc<App>,
    r: &RepoInfo,
    up: &Upstream,
    a: &Asked,
    f: Arc<flights::Flight>,
    req: Request,
) -> Response {
    let mut rx = f.watch();
    // Until the other request has its answer from the upstream.
    loop {
        if !matches!(*rx.borrow(), flights::State::Starting) {
            break;
        }
        if rx.changed().await.is_err() {
            break;
        }
    }
    let now = rx.borrow().clone();
    let ranged = req.headers().contains_key(header::RANGE);
    let flights::State::Streaming {
        path,
        length,
        content_type,
        last_modified,
        ..
    } = now
    else {
        return files_cached(app, r, up, a, req).await;
    };
    if ranged {
        // A part: once it is all here.
        while matches!(*rx.borrow(), flights::State::Streaming { .. }) {
            if rx.changed().await.is_err() {
                break;
            }
        }
        return files_cached(app, r, up, a, req).await;
    }
    let Ok(file) = tokio::fs::File::open(&path).await else {
        // Moved into the store: kept once the lead has put it in the
        // cache (before, the cache does not have it and this one would
        // fetch it again).
        while matches!(*rx.borrow(), flights::State::Streaming { .. }) {
            if rx.changed().await.is_err() {
                break;
            }
        }
        return files_cached(app, r, up, a, req).await;
    };
    let counts = crate::serving::stats::counts(req.method(), req.headers());
    let body =
        futures_util::stream::unfold((file, rx, 0u64), |(mut file, mut rx, sent)| async move {
            use tokio::io::AsyncReadExt;
            loop {
                let (written, end) = match &*rx.borrow() {
                    flights::State::Streaming { written, .. } => (*written, false),
                    flights::State::Done { written } => (*written, true),
                    _ => (0, true),
                };
                if sent < written {
                    let want = (written - sent).min(256 << 10) as usize;
                    let mut buf = vec![0u8; want];
                    return match file.read(&mut buf).await {
                        Ok(0) | Err(_) => Some((
                            Err(std::io::Error::other("the file being fetched went away")),
                            (file, rx, u64::MAX),
                        )),
                        Ok(n) => {
                            buf.truncate(n);
                            Some((
                                Ok(axum::body::Bytes::from(buf)),
                                (file, rx, sent + n as u64),
                            ))
                        }
                    };
                }
                if end {
                    if sent == written && written > 0
                        || matches!(*rx.borrow(), flights::State::Done { .. })
                    {
                        return None;
                    }
                    return if sent == u64::MAX {
                        None
                    } else {
                        Some((
                            Err(std::io::Error::other("the upstream broke off")),
                            (file, rx, u64::MAX),
                        ))
                    };
                }
                if rx.changed().await.is_err() {
                    return None;
                }
            }
        });
    let mut out = Response::new(Body::from_stream(body));
    // The lead's headers, as it streams the same file.
    streamed_headers(out.headers_mut(), length, &content_type, &last_modified);
    app.stats.named(counts, &out, r, &a.name, "");
    out
}

/// Files a proxy is fetching now, by (repository, path): requests for
/// one meanwhile follow the first instead of asking the upstream again.
mod flights {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, OnceLock};

    #[derive(Debug, Clone)]
    pub enum State {
        /// Asking the upstream.
        Starting,
        /// Being written to `path`; `written` bytes so far.
        Streaming {
            path: PathBuf,
            length: Option<u64>,
            content_type: String,
            last_modified: String,
            written: u64,
        },
        /// All written, and kept.
        Done { written: u64 },
        /// Not streamed (the upstream said it had not changed, or had it
        /// not, or failed): ask as any request does.
        Over,
    }

    pub struct Flight {
        tx: tokio::sync::watch::Sender<State>,
    }

    impl Flight {
        pub fn watch(&self) -> tokio::sync::watch::Receiver<State> {
            self.tx.subscribe()
        }
    }

    type Key = (String, String);

    fn all() -> &'static Mutex<HashMap<Key, Arc<Flight>>> {
        static M: OnceLock<Mutex<HashMap<Key, Arc<Flight>>>> = OnceLock::new();
        M.get_or_init(Default::default)
    }

    pub enum Claim {
        Lead(Lead),
        Follow(Arc<Flight>),
    }

    /// The flight fetching this file now, if any.
    pub fn current(key: &Key) -> Option<Arc<Flight>> {
        all()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .cloned()
    }

    /// The first asking for a file leads its fetch; the others follow.
    pub fn claim(key: &Key) -> Claim {
        let mut m = all().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = m.get(key) {
            return Claim::Follow(f.clone());
        }
        let (tx, _) = tokio::sync::watch::channel(State::Starting);
        let f = Arc::new(Flight { tx });
        m.insert(key.clone(), f.clone());
        Claim::Lead(Lead {
            key: key.clone(),
            flight: f,
            over: false,
        })
    }

    /// The leading request's hold on a flight: ended (Over, unless Done)
    /// and forgotten when dropped, however the request ends.
    pub struct Lead {
        key: Key,
        flight: Arc<Flight>,
        over: bool,
    }

    impl Lead {
        pub fn streaming(
            &self,
            path: PathBuf,
            length: Option<u64>,
            content_type: &str,
            last_modified: &str,
        ) {
            self.flight.tx.send_replace(State::Streaming {
                path,
                length,
                content_type: content_type.to_string(),
                last_modified: last_modified.to_string(),
                written: 0,
            });
        }

        pub fn wrote(&self, n: u64) {
            self.flight.tx.send_modify(|s| {
                if let State::Streaming { written, .. } = s {
                    *written = n;
                }
            });
        }

        pub fn done(&mut self, n: u64) {
            self.over = true;
            self.flight.tx.send_replace(State::Done { written: n });
        }
    }

    impl Drop for Lead {
        fn drop(&mut self) {
            if !self.over {
                self.flight.tx.send_replace(State::Over);
            }
            let mut m = all().lock().unwrap_or_else(|e| e.into_inner());
            if m.get(&self.key)
                .is_some_and(|f| Arc::ptr_eq(f, &self.flight))
            {
                m.remove(&self.key);
            }
        }
    }
}

/// Through the common proxy path: the cache row, fetched whole when
/// needed, then served as a blob is (ranges, validators).
async fn files_cached(
    app: &Arc<App>,
    r: &RepoInfo,
    up: &Upstream,
    a: &Asked,
    req: Request,
) -> Response {
    let row = match get(app, r, up, a).await {
        Ok(Got::Row(row)) => Some(*row),
        Ok(Got::Missing | Got::Moved(_)) => return status(StatusCode::NOT_FOUND),
        Err(e) => return e.answer(&r.name),
    };
    files_kept(app, r, a, row, req).await
}

/// Serves what the cache keeps for `a`.
async fn files_kept(
    app: &Arc<App>,
    r: &RepoInfo,
    a: &Asked,
    row: Option<CacheRow>,
    req: Request,
) -> Response {
    let Some(row) = row else {
        return status(StatusCode::NOT_FOUND);
    };
    let Some(sha) = row.sha256 else {
        return status(StatusCode::NOT_FOUND);
    };
    let counts = crate::serving::stats::counts(req.method(), req.headers());
    let file = r.store().path(&sha);
    let name = a.path.rsplit('/').next().unwrap_or("").to_string();
    let name = String::from_utf8_lossy(&crate::serving::percent_decode(&name)).into_owned();
    let class = crate::serving::upstream_class(&r.format, &name, a.kind == CacheKind::Meta);
    let mut resp = crate::serving::serve_kept(&file, &sha, &name, None, class, req).await;
    kept_type(&mut resp, &row);
    app.stats.named(counts, &resp, r, &a.name, "");
    used(app, &r.name, &a.path);
    resp
}

/// The upstream's answer passed to the client as it arrives, and kept:
/// when the last byte is in, the file is put in the store and the cache
/// row written. A client that goes away, an upstream that breaks off or
/// a file over the limit leaves nothing kept.
async fn files_stream(
    app: &Arc<App>,
    r: &RepoInfo,
    up: &Upstream,
    a: &Asked,
    pinned: bool,
    resp: UpResponse,
    lead: Option<flights::Lead>,
) -> Response {
    use futures_util::StreamExt;
    use std::io::Write;
    let h = |k: header::HeaderName| header_str(&resp.headers, k);
    let (etag, lm, ct) = (
        h(header::ETAG),
        h(header::LAST_MODIFIED),
        h(header::CONTENT_TYPE),
    );
    let length = length_of(&resp.headers);
    let store = r.store();
    let inc = if length.is_some_and(|n| n > MAX_FILE) {
        None
    } else {
        let s = store.clone();
        tokio::task::spawn_blocking(move || s.incoming())
            .await
            .ok()
            .and_then(|r| r.ok())
    };
    // Others asking for it meanwhile read what is written.
    let lead = match (lead, &inc) {
        (Some(l), Some(i)) => {
            l.streaming(i.path().to_path_buf(), length, &ct, &lm);
            Some(l)
        }
        _ => None,
    };
    let now = pkgpod_base::now();
    let row = CacheRow {
        path: a.path.clone(),
        kind: CacheKind::File,
        sha256: None,
        size: 0,
        content_type: ct.clone(),
        etag,
        last_modified: lm.clone(),
        fetched: now,
        used: now,
        pinned,
        name: a.name.clone(),
        version: String::new(),
    };
    struct Tee {
        up: futures_util::stream::BoxStream<
            'static,
            std::result::Result<axum::body::Bytes, UpError>,
        >,
        inc: Option<pkgpod_base::store::Incoming>,
        n: u64,
        /// What the upstream said it sends.
        length: Option<u64>,
        keep: Option<(Arc<App>, RepoInfo, CacheRow, u64)>,
        store: pkgpod_base::store::Store,
        done: bool,
        lead: Option<flights::Lead>,
    }
    impl Tee {
        /// Every byte is in: the file into the store and the cache.
        async fn finish(&mut self) {
            let (Some(inc), Some((app, repo, mut row, max))) = (self.inc.take(), self.keep.take())
            else {
                return;
            };
            if self.length.is_some_and(|l| l != self.n) {
                return;
            }
            let store = self.store.clone();
            let kept = tokio::task::spawn_blocking(move || {
                let (sha, size) = store.commit(inc, None).ok()?;
                row.sha256 = Some(sha);
                row.size = size;
                // Its upstream changed meanwhile: not kept, so not done
                // either (those following ask again).
                if !keep(&app, &repo, &row, None).ok()? {
                    return None;
                }
                if max > 0 {
                    let _ = app.engine.cache_shrink(&repo.name, max);
                }
                Some(())
            })
            .await;
            if let (Ok(Some(())), Some(l)) = (kept, self.lead.as_mut()) {
                l.done(self.n);
            }
        }
    }
    let tee = Tee {
        up: resp.body,
        inc,
        n: 0,
        length,
        keep: Some((app.clone(), r.clone(), row, up.max)),
        store,
        done: false,
        lead,
    };
    let body = futures_util::stream::unfold(tee, |mut t| async move {
        if t.done {
            return None;
        }
        match t.up.next().await {
            Some(Ok(b)) => {
                t.n += b.len() as u64;
                if let Some(inc) = t.inc.as_mut()
                    && (t.n > MAX_FILE || inc.write_all(&b).is_err())
                {
                    t.inc = None;
                    // Not kept: those following stop here too.
                    t.lead = None;
                }
                if let Some(l) = &t.lead {
                    l.wrote(t.n);
                }
                // With a length the client stops reading at the last
                // byte, before this stream would end: kept now.
                if t.length == Some(t.n) {
                    t.finish().await;
                }
                Some((Ok::<_, std::io::Error>(b), t))
            }
            Some(Err(e)) => {
                t.done = true;
                t.inc = None;
                t.lead = None;
                Some((Err(std::io::Error::other(e)), t))
            }
            None => {
                t.done = true;
                t.finish().await;
                None
            }
        }
    });
    let mut out = Response::new(Body::from_stream(body));
    streamed_headers(out.headers_mut(), length, &ct, &lm);
    out
}

/// The headers of a file streamed from the upstream as it arrives (the
/// length, type and time the upstream says, `ct` and `lm` empty where
/// it says none), and so of a HEAD of a file not kept and of a GET that
/// follows another's fetch of it: its length if known, its type or
/// bytes, its time, asked for again each time (it is not yet what is
/// kept), sandboxed.
fn streamed_headers(hs: &mut axum::http::HeaderMap, length: Option<u64>, ct: &str, lm: &str) {
    if let Some(n) = length {
        hs.insert(header::CONTENT_LENGTH, HeaderValue::from(n));
    }
    if let Ok(v) = HeaderValue::from_str(if ct.is_empty() {
        "application/octet-stream"
    } else {
        ct
    }) {
        hs.insert(header::CONTENT_TYPE, v);
    }
    if let Ok(v) = HeaderValue::from_str(lm)
        && !lm.is_empty()
    {
        hs.insert(header::LAST_MODIFIED, v);
    }
    // Not yet what is kept: revalidated, as metadata is.
    pkgpod_proto::cache::set(
        hs,
        pkgpod_proto::cache::Class::Upstream {
            meta: true,
            file: "",
        },
        StatusCode::OK,
    );
    crate::serving::sandbox(hs);
}

/// A directory of the upstream, listed as pkgpod lists its own: the
/// upstream's HTML listing (kept as metadata) read for its entries; a
/// file kept here shows its size. A HEAD (`head`) has the GET's
/// headers, its length too, and no body.
async fn files_listing(
    app: &Arc<App>,
    r: &RepoInfo,
    up: &Upstream,
    at: &At,
    query: &str,
    head: bool,
) -> Response {
    let dir = if at.rel.is_empty() {
        String::new()
    } else {
        format!("{}/", joined(&at.rel))
    };
    match files_entries(app, r, up, &at.rel).await {
        Ok(entries) => crate::serving::listing(
            &at.raw_path,
            entries,
            query,
            head,
            &Default::default(),
            None,
        ),
        Err(Listed::Missing) => status(StatusCode::NOT_FOUND),
        Err(Listed::Moved(to)) => {
            // Within the upstream: the same place through here.
            let mount = at.raw_path.strip_suffix(dir.as_str()).unwrap_or("");
            match to.strip_prefix(up.base.as_str()) {
                Some(rest) if mount.ends_with('/') => {
                    axum::response::Redirect::temporary(&format!("{mount}{rest}")).into_response()
                }
                _ => upstream_failed(
                    &r.name,
                    Failure::Unusable,
                    &format!("the upstream moves {}{dir} out of itself, to {to}", up.base),
                ),
            }
        }
        Err(Listed::Failed(e)) => e.answer(&r.name),
    }
}

/// Why a files proxy has no listing for a directory.
enum Listed {
    Missing,
    Moved(String),
    Failed(Failed),
}

/// The entries of an upstream directory (`rel`) of a files proxy.
async fn files_entries(
    app: &Arc<App>,
    r: &RepoInfo,
    up: &Upstream,
    rel: &[String],
) -> std::result::Result<Vec<crate::serving::ListEntry>, Listed> {
    let dir = if rel.is_empty() {
        String::new()
    } else {
        format!("{}/", joined(rel))
    };
    let url = format!("{}{dir}", up.base);
    let a = Asked {
        // The root's key: no path starts with a slash otherwise.
        path: if dir.is_empty() {
            "/".into()
        } else {
            dir.clone()
        },
        kind: CacheKind::Meta,
        name: dir.clone(),
        version: String::new(),
        count: false,
        url: Some(url.clone()),
        expect: None,
    };
    let row = match get(app, r, up, &a).await {
        Ok(Got::Row(row)) => *row,
        Ok(Got::Missing) => return Err(Listed::Missing),
        Ok(Got::Moved(to)) => return Err(Listed::Moved(to)),
        Err(e) => return Err(Listed::Failed(e)),
    };
    let Some(sha) = row.sha256 else {
        return Err(Listed::Missing);
    };
    let (store, app2, name, prefix) = (r.store(), app.clone(), r.name.clone(), dir.clone());
    let read = tokio::task::spawn_blocking(move || {
        let html = store.read(&sha).ok()?;
        let kept = app2
            .engine
            .cache_list(&name, &prefix, 100_000)
            .unwrap_or_default();
        Some((html, kept))
    })
    .await
    .ok()
    .flatten();
    let Some((html, kept)) = read else {
        return Err(Listed::Failed(Failed::new(
            Failure::Here,
            "the upstream's listing is not here",
        )));
    };
    // Read, as the proxy's other documents are (a group's listing too).
    used(app, &r.name, &a.path);
    let Ok(base) = reqwest::Url::parse(&url) else {
        return Err(Listed::Missing);
    };
    let (found, _) = pkgpod_mirror::files::parse_listing(&base, &String::from_utf8_lossy(&html));
    let sizes: std::collections::HashMap<&str, u64> = kept
        .iter()
        .filter(|k| k.kind == CacheKind::File)
        .filter_map(|k| Some((k.path.strip_prefix(dir.as_str())?, k.size)))
        .filter(|(rest, _)| !rest.contains('/'))
        .collect();
    Ok(found
        .into_iter()
        .map(|(name, is_dir, _)| crate::serving::ListEntry {
            size: if is_dir {
                None
            } else {
                sizes.get(percent_encode(&name).as_str()).copied()
            },
            name,
            dir: is_dir,
            modified: None,
        })
        .collect())
}

/// A files proxy's entries for a group's listing: none when the
/// upstream has no such directory, an error when it could not be read
/// (it failed, or moved the directory: a group lists no redirect).
pub(crate) async fn group_entries(
    app: &Arc<App>,
    m: &Served,
    rel: &[String],
) -> std::result::Result<Option<Vec<crate::serving::ListEntry>>, String> {
    let up = Upstream::of(app, &m.repo)
        .await
        .map_err(|e| e.to_string())?;
    match files_entries(app, &m.repo, &up, rel).await {
        Ok(es) => Ok(Some(es)),
        Err(Listed::Missing) => Ok(None),
        Err(Listed::Moved(to)) => Err(format!("the upstream moves the directory to {to}")),
        Err(Listed::Failed(e)) => Err(e.why),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    /// What a request is, for a format, as its rules in the registry
    /// say.
    fn classify(format: &str, rel: &[String]) -> Option<Asked> {
        rules(format)?.classify(rel)
    }

    /// What the upstream is asked for a document in, as the format's
    /// rules in the registry say.
    fn accept(format: &str, a: &Asked) -> Option<&'static str> {
        rules(format).and_then(|rules| rules.accept(a))
    }

    /// The metadata that says whether the upstream has package `name`,
    /// as the format's rules in the registry say.
    fn name_doc(format: &str, name: &str) -> Option<String> {
        rules(format)?.name_doc(name)
    }

    #[test]
    fn urls_and_pypi() {
        let a = classify("pypi", &v(&["simple", "Foo.Bar"])).unwrap();
        assert_eq!(
            (a.kind, a.name.as_str(), a.path.as_str()),
            (CacheKind::Meta, "foo-bar", "simple/foo-bar/")
        );
        let a = classify(
            "pypi",
            &v(&["files", "foo-bar", "foo_bar-1.2-py3-none-any.whl"]),
        )
        .unwrap();
        assert_eq!(
            (a.kind, a.version.as_str(), a.count),
            (CacheKind::File, "1.2", true)
        );
        let a = classify("pypi", &v(&["files", "foo-bar", "foo_bar-1.2.tar.gz"])).unwrap();
        assert_eq!(a.version, "1.2");
        let a = classify(
            "pypi",
            &v(&["files", "foo-bar", "foo_bar-1.2-py3-none-any.whl.metadata"]),
        )
        .unwrap();
        assert!(!a.count);
    }

    /// A pypi proxy's project page from its upstream's PEP 691 JSON
    /// `page`, as its rules make it for a request with headers `h` whose
    /// Accept asks for `form` (the type it is then sent as), at `base`.
    fn pypi_page(
        h: &axum::http::HeaderMap,
        page: &Value,
        base: &str,
        project: &str,
        form: pkgpod_pypi::protocol::Form,
        head: bool,
    ) -> Response {
        let rules = crate::registry::get().proxy_rules("pypi").unwrap();
        let a = classify("pypi", &v(&["simple", project])).unwrap();
        let mut h = h.clone();
        h.insert(
            header::ACCEPT,
            HeaderValue::from_static(form.content_type()),
        );
        let bytes = page.to_string();
        let doc = Doc {
            bytes: bytes.as_bytes(),
            view: false,
            base,
            headers: &h,
            head,
        };
        let Made::Reply(r) = rules.make(&a, doc) else {
            panic!("no page");
        };
        assert_eq!(r.headers()[header::CONTENT_TYPE], form.content_type());
        r.map(Body::new)
    }

    /// A proxy's pypi project page, HTML or JSON as asked, says that it
    /// varies by Accept, and a HEAD has the GET's length.
    #[tokio::test]
    async fn a_pypi_page_varies_by_accept() {
        let doc = json!({"meta": {"api-version": "1.0"}, "name": "hello",
                         "files": [{"filename": "hello-1.0.tar.gz", "url": "x",
                                    "hashes": {"sha256": "0".repeat(64)}}]});
        use pkgpod_pypi::protocol::Form;
        for form in [Form::Html, Form::PepHtml, Form::Json] {
            let mut got = Vec::new();
            for head in [false, true] {
                let none = axum::http::HeaderMap::new();
                let r = pypi_page(&none, &doc, "http://h/pp/", "hello", form, head);
                let vary: Vec<String> = r
                    .headers()
                    .get_all(header::VARY)
                    .iter()
                    .map(|v| v.to_str().unwrap().to_string())
                    .collect();
                let len = r
                    .headers()
                    .get(header::CONTENT_LENGTH)
                    .map(|v| v.to_str().unwrap().to_string());
                let b = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
                got.push((vary, len, b.len()));
            }
            let n = got[0].2;
            assert!(n > 0, "{form:?}");
            let want = (vec!["Accept".to_string()], Some(n.to_string()));
            assert_eq!(
                got,
                [(want.0.clone(), want.1.clone(), n), (want.0, want.1, 0)],
                "{form:?}"
            );
        }
    }

    /// A pypi proxy's project page is JSON or HTML by the q-values of
    /// Accept, as a hosted repository's: JSON refused (q=0) or weighed
    /// below HTML is HTML; `*/*` and no Accept are HTML.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pypi_proxy_page_weighs_accept() {
        use tower::ServiceExt;
        let (_d, app) = app();
        let up = stub(|_, path, c| match path {
            "/simple/hello/" => reply(
                c,
                "200 OK\r\nContent-Type: application/vnd.pypi.simple.v1+json",
                json!({"meta": {"api-version": "1.0"}, "name": "hello",
                       "files": [{"filename": "hello-1.0.0.tar.gz",
                                  "url": "hello-1.0.0.tar.gz", "hashes": {}}]})
                .to_string()
                .as_bytes(),
            ),
            _ => reply(c, "404 Not Found", b""),
        });
        proxy_repo(&app, "pp", "pypi", &format!("{up}simple/"));
        let (json, html) = (
            "application/vnd.pypi.simple.v1+json",
            "text/html; charset=utf-8",
        );
        // "": no Accept.
        let html_asked = [
            "",
            "text/html",
            "*/*",
            "application/vnd.pypi.simple.v1+json;q=0, text/html",
            "application/vnd.pypi.simple.v1+json; q=0",
            "application/vnd.pypi.simple.v1+json; q=0.5, text/html",
            "application/vnd.pypi.simple.v1+json; q=0.2, */*; q=0.5",
        ];
        let json_asked = [
            json,
            "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01",
            "text/html; q=0.5, application/vnd.pypi.simple.v1+json",
        ];
        let cases = html_asked.map(|a| (a, html));
        for (accept, want) in cases.into_iter().chain(json_asked.map(|a| (a, json))) {
            let mut req = axum::http::Request::builder()
                .uri("/pp/simple/hello/")
                .header(header::HOST, "localhost");
            if !accept.is_empty() {
                req = req.header(header::ACCEPT, accept);
            }
            let resp = crate::serving::router(app.clone())
                .oneshot(req.body(Body::empty()).unwrap())
                .await
                .unwrap();
            let st = resp.status();
            let ct = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|v| v.to_str().unwrap().to_string());
            let b = axum::body::to_bytes(resp.into_body(), 1 << 16)
                .await
                .unwrap();
            let body = String::from_utf8(b.to_vec()).unwrap();
            assert_eq!(
                (st, ct.as_deref(), body.starts_with('{')),
                (StatusCode::OK, Some(want), want == json),
                "Accept {accept:?}: {body}"
            );
        }
    }

    /// A pypi proxy's project page weighs every Accept line, as one
    /// list (RFC 9110, 5.3), not the first alone.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pypi_proxy_page_reads_every_accept_line() {
        use tower::ServiceExt;
        let (_d, app) = app();
        let up = stub(|_, path, c| match path {
            "/simple/hello/" => reply(
                c,
                "200 OK\r\nContent-Type: application/vnd.pypi.simple.v1+json",
                json!({"meta": {"api-version": "1.0"}, "name": "hello",
                       "files": [{"filename": "hello-1.0.0.tar.gz",
                                  "url": "hello-1.0.0.tar.gz", "hashes": {}}]})
                .to_string()
                .as_bytes(),
            ),
            _ => reply(c, "404 Not Found", b""),
        });
        proxy_repo(&app, "pp", "pypi", &format!("{up}simple/"));
        let json = "application/vnd.pypi.simple.v1+json";
        let cases = [
            (["text/html; q=0.5", json], json),
            (
                ["application/vnd.pypi.simple.v1+json; q=0.5", "text/html"],
                "text/html; charset=utf-8",
            ),
        ];
        let mut wrong = Vec::new();
        for (lines, want) in cases {
            let mut req = axum::http::Request::builder()
                .uri("/pp/simple/hello/")
                .header(header::HOST, "localhost");
            for l in lines {
                req = req.header(header::ACCEPT, l);
            }
            let req = req.body(Body::empty()).unwrap();
            assert_eq!(req.headers().get_all(header::ACCEPT).iter().count(), 2);
            let resp = crate::serving::router(app.clone())
                .oneshot(req)
                .await
                .unwrap();
            let got = (
                resp.status(),
                resp.headers()
                    .get(header::CONTENT_TYPE)
                    .map(|v| v.to_str().unwrap().to_string()),
            );
            if got != (StatusCode::OK, Some(want.to_string())) {
                wrong.push(format!("{lines:?}: {got:?}, {want} expected"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// What each request is, as a pypi proxy asks its upstream for it:
    /// its kind, project (normalized), cache path, version and whether
    /// it counts; the project and the file encoded in the path, a
    /// `.metadata` (PEP 658) not counted. A name that normalizes to
    /// nothing, the project list, a label's path and any other are
    /// nothing to ask. A project's page is asked for in PEP 691 JSON.
    #[test]
    fn pypi_what_a_proxy_asks() {
        let file = CacheKind::File;
        let meta = CacheKind::Meta;
        // Kind, project, cache path, version, counted.
        type Is = (CacheKind, &'static str, &'static str, &'static str, bool);
        let rows: &[(&[&str], Option<Is>)] = &[
            (
                &["simple", "hello"],
                Some((meta, "hello", "simple/hello/", "", false)),
            ),
            (
                &["simple", "Up_Pkg"],
                Some((meta, "up-pkg", "simple/up-pkg/", "", false)),
            ),
            (
                &["simple", "Foo..Bar"],
                Some((meta, "foo-bar", "simple/foo-bar/", "", false)),
            ),
            (
                &["simple", "a b"],
                Some((meta, "a b", "simple/a%20b/", "", false)),
            ),
            (
                &["simple", "h%llo"],
                Some((meta, "h%llo", "simple/h%25llo/", "", false)),
            ),
            (
                &["simple", "a?b"],
                Some((meta, "a?b", "simple/a%3Fb/", "", false)),
            ),
            (
                &["simple", "-acme-"],
                Some((meta, "acme", "simple/acme/", "", false)),
            ),
            (&["simple", "-"], None),
            (&["simple", "_."], None),
            (&["simple", ""], None),
            (&["simple"], None),
            (&["simple", "hello", ""], None),
            (&["simple", "hello", "index.json"], None),
            (
                &["files", "Hello_World", "Hello_World-1.0.0.tar.gz"],
                Some((
                    file,
                    "hello-world",
                    "files/hello-world/Hello_World-1.0.0.tar.gz",
                    "1.0.0",
                    true,
                )),
            ),
            (
                &["files", "up-pkg", "up_pkg-1.0.0-py3-none-any.whl"],
                Some((
                    file,
                    "up-pkg",
                    "files/up-pkg/up_pkg-1.0.0-py3-none-any.whl",
                    "1.0.0",
                    true,
                )),
            ),
            (
                &["files", "up-pkg", "up_pkg-1.0.0-py3-none-any.whl.metadata"],
                Some((
                    file,
                    "up-pkg",
                    "files/up-pkg/up_pkg-1.0.0-py3-none-any.whl.metadata",
                    "1.0.0",
                    false,
                )),
            ),
            (
                &["files", "acme", "acme-1.0.whl.metadata.metadata"],
                Some((
                    file,
                    "acme",
                    "files/acme/acme-1.0.whl.metadata.metadata",
                    "1.0",
                    false,
                )),
            ),
            (
                &["files", "hello", "hello-1.0.zip"],
                Some((file, "hello", "files/hello/hello-1.0.zip", "1.0", true)),
            ),
            (
                &["files", "hello", "nope.whl"],
                Some((file, "hello", "files/hello/nope.whl", "", true)),
            ),
            (
                &["files", "hello", "hello 1.0.tar.gz"],
                Some((file, "hello", "files/hello/hello%201.0.tar.gz", "", true)),
            ),
            (
                &["files", "a#b", "a#b-1.0.tar.gz"],
                Some((file, "a#b", "files/a%23b/a%23b-1.0.tar.gz", "1.0", true)),
            ),
            (
                &["files", "hello", ""],
                Some((file, "hello", "files/hello/", "", true)),
            ),
            (&["files", "-", "x-1.0.tar.gz"], None),
            (&["files", "", "x-1.0.tar.gz"], None),
            (&["files", "hello"], None),
            (&["files"], None),
            (&["files", "hello", "x", "hello-1.0.tar.gz"], None),
            (&["@x", "simple"], None),
            (&["@first", "simple", "hello"], None),
            (&["legacy"], None),
            (&[""], None),
            (&[], None),
        ];
        for (rel, want) in rows {
            let got = classify("pypi", &v(rel)).map(|a| {
                assert_eq!((&a.url, &a.expect), (&None, &None), "{rel:?}");
                (a.kind, a.name, a.path, a.version, a.count)
            });
            let want = want.map(|(k, n, p, ver, c)| (k, n.into(), p.into(), ver.into(), c));
            assert_eq!(got, want, "{rel:?}");
        }
        for (name, doc) in [
            ("hello", Some("simple/hello/")),
            ("a b", Some("simple/a%20b/")),
            ("a?b", Some("simple/a%3Fb/")),
            ("", None),
        ] {
            assert_eq!(name_doc("pypi", name).as_deref(), doc, "{name}");
        }
        let page = classify("pypi", &v(&["simple", "hello"])).unwrap();
        assert_eq!(
            accept("pypi", &page),
            Some("application/vnd.pypi.simple.v1+json")
        );
        let f = classify("pypi", &v(&["files", "hello", "hello-1.0.zip"])).unwrap();
        assert_eq!(accept("pypi", &f), None);
    }

    /// A pypi project name that normalizes to nothing (`-`, `_.`) names
    /// no project: neither its page nor a file of it is a request of
    /// the proxy's, nor is a group's lookup of it a document of the
    /// upstream (which would be its index's `simple//`).
    #[test]
    fn a_pypi_name_of_nothing_is_no_project() {
        let mut wrong = Vec::new();
        for rel in [
            &["simple", "-"][..],
            &["simple", "_."][..],
            &["files", "-", "x-1.0.tar.gz"][..],
        ] {
            if let Some(a) = classify("pypi", &v(rel)) {
                wrong.push(format!("{rel:?}: asked as {}", a.path));
            }
        }
        if let Some(p) = name_doc("pypi", "") {
            wrong.push(format!("a group's lookup of no name: asked as {p}"));
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A pypi proxy's project page is a hosted page's equal. A name not
    /// normalized is a 308 to the normalized one and a name that is
    /// nothing normalized a 404, neither asked of the upstream; the
    /// page has an ETag of the bytes sent, and an If-None-Match that
    /// names it is answered 304 with that ETag, Cache-Control and Vary
    /// and no body, by GET and HEAD.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pypi_proxy_page_revalidates_and_redirects() {
        use tower::ServiceExt;
        let (_d, app) = app();
        let asked = Arc::new(Mutex::new(Vec::<String>::new()));
        let asked2 = asked.clone();
        let up = stub(move |_, path, c| {
            asked2.lock().unwrap().push(path.to_string());
            match path {
                "/simple/hello/" => reply(
                    c,
                    "200 OK\r\nContent-Type: application/vnd.pypi.simple.v1+json",
                    json!({"meta": {"api-version": "1.0"}, "name": "hello",
                           "files": [{"filename": "hello-1.0.0.tar.gz",
                                      "url": "hello-1.0.0.tar.gz", "hashes": {}}]})
                    .to_string()
                    .as_bytes(),
                ),
                _ => reply(c, "404 Not Found", b""),
            }
        });
        proxy_repo(&app, "pp", "pypi", &format!("{up}simple/"));
        let ask = |method: Method, path: &str, inm: Option<&str>| {
            let mut req = axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, "localhost");
            if let Some(v) = inm {
                req = req.header(header::IF_NONE_MATCH, v);
            }
            let app = app.clone();
            async move {
                let resp = crate::serving::router(app)
                    .oneshot(req.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let st = resp.status();
                let said = |k: header::HeaderName| {
                    resp.headers()
                        .get(k)
                        .map(|v| v.to_str().unwrap().to_string())
                };
                let h = [
                    said(header::LOCATION),
                    said(header::ETAG),
                    said(header::CACHE_CONTROL),
                    said(header::VARY),
                    said(header::CONTENT_TYPE),
                    said(header::CONTENT_LENGTH),
                ];
                let b = axum::body::to_bytes(resp.into_body(), 1 << 16)
                    .await
                    .unwrap();
                (st, h, b.to_vec())
            }
        };
        let mut wrong = Vec::new();
        for method in [Method::GET, Method::HEAD] {
            for (path, want) in [
                ("/pp/simple/Hello/", Some("/pp/simple/hello/")),
                ("/pp/simple/hel.LO", Some("/pp/simple/hel-lo/")),
                ("/pp/simple/-/", None),
                ("/pp/files/_/hello-1.0.0.tar.gz", None),
            ] {
                let (st, h, _) = ask(method.clone(), path, None).await;
                let w = match want {
                    Some(to) => (StatusCode::PERMANENT_REDIRECT, Some(to.to_string())),
                    None => (StatusCode::NOT_FOUND, None),
                };
                if (st, h[0].clone()) != w {
                    wrong.push(format!("{method} {path}: {st} {:?}, {w:?} expected", h[0]));
                }
            }
        }
        let up_asked = asked.lock().unwrap().clone();
        if !up_asked.is_empty() {
            wrong.push(format!("the upstream asked for {up_asked:?}"));
        }
        let (st, h, body) = ask(Method::GET, "/pp/simple/hello/", None).await;
        let tag = format!("\"{}\"", pkgpod_base::Digest::of(&body).hex());
        if st != StatusCode::OK || h[1].as_ref() != Some(&tag) {
            wrong.push(format!("the page: {st} {h:?}, ETag {tag} expected"));
        }
        let (st, hh, b) = ask(Method::HEAD, "/pp/simple/hello/", None).await;
        if (st, &hh, b.len()) != (StatusCode::OK, &h, 0) {
            wrong.push(format!("its HEAD: {st} {hh:?} ({} bytes)", b.len()));
        }
        for method in [Method::GET, Method::HEAD] {
            for inm in [tag.clone(), format!("W/{tag}"), "*".into()] {
                let (st, got, b) = ask(method.clone(), "/pp/simple/hello/", Some(&inm)).await;
                // No type (the router says a length of 0, which the
                // connection leaves out of a 304).
                let got = &got[..5];
                let want = [None, h[1].clone(), h[2].clone(), h[3].clone(), None];
                if (st, got, b.len()) != (StatusCode::NOT_MODIFIED, &want[..], 0) {
                    wrong.push(format!(
                        "{method} If-None-Match {inm}: {st} {got:?} ({} bytes), 304 {want:?} expected",
                        b.len()
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn maven_requests() {
        let a = classify("maven", &v(&["org", "ex", "app", "1.0", "app-1.0.jar"])).unwrap();
        assert_eq!(
            (a.kind, a.name.as_str(), a.version.as_str(), a.count),
            (CacheKind::File, "org.ex:app", "1.0", true)
        );
        let a = classify(
            "maven",
            &v(&["org", "ex", "app", "1.0", "app-1.0.jar.sha1"]),
        )
        .unwrap();
        assert_eq!((a.kind, a.count), (CacheKind::File, false));
        let a = classify("maven", &v(&["org", "ex", "app", "1.0", "app-1.0.pom"])).unwrap();
        assert!(!a.count);
        let a = classify("maven", &v(&["org", "ex", "app", "maven-metadata.xml"])).unwrap();
        assert_eq!((a.kind, a.name.as_str()), (CacheKind::Meta, "org.ex:app"));
        let a = classify(
            "maven",
            &v(&[
                "org",
                "ex",
                "app",
                "1.1-SNAPSHOT",
                "maven-metadata.xml.sha1",
            ]),
        )
        .unwrap();
        assert_eq!((a.kind, a.name.as_str()), (CacheKind::Meta, "org.ex:app"));
        let a = classify(
            "maven",
            &v(&[
                "org",
                "ex",
                "app",
                "1.1-SNAPSHOT",
                "app-1.1-20260101.120000-1.jar",
            ]),
        )
        .unwrap();
        assert_eq!(a.kind, CacheKind::Meta);
        assert!(classify("maven", &v(&["org", "ex", "app", "1.0", "other-1.0.jar"])).is_none());
    }

    /// npm's packument and tarball of a package, a scoped one's too; a
    /// lone scope names no package (its upstream is not asked for it),
    /// and npm's own endpoints are not a package's.
    #[test]
    fn npm_requests() {
        let a = classify("npm", &v(&["@team", "lib"])).unwrap();
        assert_eq!(
            (a.kind, a.name.as_str(), a.path.as_str()),
            (CacheKind::Meta, "@team/lib", "@team%2Flib")
        );
        let a = classify("npm", &v(&["hello", "-", "hello-1.0.0.tgz"])).unwrap();
        assert_eq!(
            (a.kind, a.name.as_str(), a.version.as_str(), a.count),
            (CacheKind::File, "hello", "1.0.0", true)
        );
        for rel in [&["@first"][..], &["@"], &["-", "ping"]] {
            assert!(classify("npm", &v(rel)).is_none(), "{rel:?}");
        }
    }

    /// What each npm request is, as a proxy asks its upstream for it:
    /// its kind, package, cache path, version and whether it counts; the
    /// names encoded in the path (a scope's slash too), a tarball's
    /// version where its file is named after the package, and an empty
    /// segment a name as any other. The proxy's own (`-`), a lone scope
    /// and what is under a package but its tarballs are nothing to ask.
    /// A group's name of a package is its packument's path.
    #[test]
    fn npm_requests_table() {
        let file = CacheKind::File;
        let meta = CacheKind::Meta;
        // Kind, package, cache path, version, counted.
        type Is = (CacheKind, &'static str, &'static str, &'static str, bool);
        let rows: &[(&[&str], Option<Is>)] = &[
            (&["hello"], Some((meta, "hello", "hello", "", false))),
            (
                &["@team", "lib"],
                Some((meta, "@team/lib", "@team%2Flib", "", false)),
            ),
            (&["a b"], Some((meta, "a b", "a%20b", "", false))),
            (&["h%llo"], Some((meta, "h%llo", "h%25llo", "", false))),
            (&[""], Some((meta, "", "", "", false))),
            (&["@", ""], Some((meta, "@/", "@%2F", "", false))),
            (
                &["hello", "-", "hello-1.0.0.tgz"],
                Some((file, "hello", "hello/-/hello-1.0.0.tgz", "1.0.0", true)),
            ),
            (
                &["@team", "lib", "-", "lib-1.0.0.tgz"],
                Some((
                    file,
                    "@team/lib",
                    "@team%2Flib/-/lib-1.0.0.tgz",
                    "1.0.0",
                    true,
                )),
            ),
            (
                &["hello", "-", "other-1.0.0.tgz"],
                Some((file, "hello", "hello/-/other-1.0.0.tgz", "", true)),
            ),
            (
                &["hello", "-", "hello 1.tgz"],
                Some((file, "hello", "hello/-/hello%201.tgz", "", true)),
            ),
            (
                &["hello", "-", ".tgz"],
                Some((file, "hello", "hello/-/.tgz", "", true)),
            ),
            (&["hello", "-", "hello-1.0.0.tar"], None),
            (&["hello", "-", "hello-1.0.0.tgz", "x"], None),
            (&["hello", "1.0.0"], None),
            (&["hello", "-"], None),
            (&["@team", "lib", "1.0.0"], None),
            (&[], None),
            (&["-"], None),
            (&["-", "ping"], None),
            (&["-", "v1", "search"], None),
            (&["-", "package", "hello", "dist-tags"], None),
            (&["@"], None),
            (&["@first"], None),
            (&["-hello"], None),
        ];
        for (rel, want) in rows {
            let got = classify("npm", &v(rel)).map(|a| {
                assert_eq!((&a.url, &a.expect), (&None, &None), "{rel:?}");
                (a.kind, a.name, a.path, a.version, a.count)
            });
            let want = want.map(|(k, n, p, ver, c)| (k, n.into(), p.into(), ver.into(), c));
            assert_eq!(got, want, "{rel:?}");
        }
        for (name, doc) in [
            ("hello", "hello"),
            ("@team/lib", "@team%2Flib"),
            ("a b", "a%20b"),
            ("", ""),
        ] {
            assert_eq!(name_doc("npm", name).as_deref(), Some(doc), "{name}");
        }
        assert_eq!(
            accept("npm", &classify("npm", &v(&["hello"])).unwrap()),
            None
        );
    }

    /// A files proxy's request is the file server's path as asked, each
    /// segment encoded (a '#', a '%', a space; a label's '@' is as it
    /// is), empty segments kept: a file, the same as its package,
    /// counted, of no version. Its address is no file; no document
    /// names a package.
    #[test]
    fn files_requests_table() {
        let rows: &[(&[&str], Option<&str>)] = &[
            (&["a"], Some("a")),
            (&["dir", "b.img"], Some("dir/b.img")),
            (&["a", ""], Some("a/")),
            (&["", "a"], Some("/a")),
            (&[""], Some("")),
            (&["@stable", "a.txt"], Some("@stable/a.txt")),
            (&["a b"], Some("a%20b")),
            (&["a#b"], Some("a%23b")),
            (&["%"], Some("%25")),
            (&["v2", "x.txt"], Some("v2/x.txt")),
            (&[], None),
        ];
        for (rel, want) in rows {
            let got = classify("files", &v(rel)).map(|a| {
                assert_eq!((&a.url, &a.expect), (&None, &None), "{rel:?}");
                assert_eq!(
                    (a.kind, &a.name, a.version.as_str(), a.count),
                    (CacheKind::File, &a.path, "", true),
                    "{rel:?}"
                );
                a.path
            });
            assert_eq!(got.as_deref(), *want, "{rel:?}");
        }
        for name in ["hello", "dir/a.txt", ""] {
            assert_eq!(name_doc("files", name), None, "{name}");
        }
        let a = classify("files", &v(&["a"])).unwrap();
        assert_eq!(accept("files", &a), None);
    }

    /// A file server's file is asked for again once old, as any proxy's
    /// document is; another format's file is kept as it is. A files
    /// proxy needs its upstream: it has no public default.
    #[test]
    fn a_file_server_s_files_are_renewed() {
        let (_d, app) = app();
        let row = |kind| CacheRow {
            path: "a".into(),
            kind,
            sha256: None,
            size: 0,
            content_type: String::new(),
            etag: String::new(),
            last_modified: String::new(),
            fetched: 0,
            used: 0,
            pinned: false,
            name: "a".into(),
            version: String::new(),
        };
        for (format, files) in [
            ("files", true),
            ("npm", false),
            ("pypi", false),
            ("cargo", false),
            ("go", false),
            ("maven", false),
        ] {
            let name = format!("renew-{format}");
            let r = proxy_repo(&app, &name, format, "http://127.0.0.1:9/");
            assert_eq!(renews(&r, &row(CacheKind::File)), files, "{format}");
            assert!(renews(&r, &row(CacheKind::Meta)), "{format}");
            assert!(!renews(&r, &row(CacheKind::Miss)), "{format}");
        }
        let refused = check_settings("files", None).unwrap_err();
        assert_eq!(
            refused.to_string(),
            "a files proxy needs upstream: the file server's base URL (https://…/)"
        );
        let up = |format| {
            let u = pkgpod_base::addr::Use::ProxyUpstream { format };
            Address::parse("http://127.0.0.1:9/", u).unwrap()
        };
        assert!(check_settings("files", Some(&up("files"))).is_ok());
        for f in ["npm", "pypi", "cargo", "go", "maven"] {
            assert!(check_settings(f, None).is_ok(), "{f}");
            assert!(check_settings(f, Some(&up(f))).is_ok(), "{f}");
        }
    }

    /// npm's dist-tags of a package are asked for as its packument is (a
    /// scoped name's either way it is written: `@team%2flib` comes split
    /// as `@team/lib`); no other path under `-/package` is a package's
    /// tags, nor are a lone scope's or npm's own `-`.
    #[test]
    fn npm_dist_tags_are_a_packuments() {
        let packument = |rel: &[&str]| {
            let rel = v(rel);
            crate::registry::get()
                .proxy_rules("npm")
                .and_then(|rules| rules.view(&rel))
                .and_then(|n| classify("npm", n))
                .map(|a| (a.kind, a.name, a.path))
        };
        assert_eq!(
            packument(&["-", "package", "hello", "dist-tags"]),
            Some((CacheKind::Meta, "hello".into(), "hello".into()))
        );
        assert_eq!(
            packument(&["-", "package", "@team", "lib", "dist-tags"]),
            Some((CacheKind::Meta, "@team/lib".into(), "@team%2Flib".into()))
        );
        for rel in [
            &["-", "package", "hello"][..],
            &["-", "package", "dist-tags"],
            &["-", "package", "hello", "dist-tags", "latest"],
            &["-", "package", "hello", "x", "dist-tags"],
            &["-", "package", "@team", "dist-tags"],
            &["-", "package", "-", "dist-tags"],
            &["-", "-", "package", "hello", "dist-tags"],
            &["hello", "dist-tags"],
        ] {
            assert_eq!(packument(rel), None, "{rel:?}");
        }
    }

    #[test]
    fn go_requests() {
        let a = classify("go", &v(&["example.com", "greet", "@v", "v1.0.0.zip"])).unwrap();
        assert_eq!(a.kind, CacheKind::File);
        assert_eq!(
            (a.name.as_str(), a.version.as_str(), a.count),
            ("example.com/greet", "v1.0.0", true)
        );
        assert_eq!(a.path, "example.com/greet/@v/v1.0.0.zip");
        let a = classify("go", &v(&["example.com", "greet", "@v", "list"])).unwrap();
        assert_eq!(a.kind, CacheKind::Meta);
        assert_eq!(
            classify("go", &v(&["example.com", "greet", "@latest"]))
                .unwrap()
                .kind,
            CacheKind::Meta
        );
        assert!(classify("go", &v(&["example.com", "greet", "@v", "v1.0.0.exe"])).is_none());
        assert!(classify("go", &v(&["@v", "list"])).is_none());
        let up = Upstream {
            base: String::new(),
            generation: 0,
            ttl: 0,
            max: 0,
            exclude: v(&["example.com/internal/*", "corp.example/x"]),
        };
        assert!(up.excluded("example.com/internal/tool") && up.excluded("corp.example/x"));
        assert!(!up.excluded("corp.example/xy") && !up.excluded("example.com/greet"));
    }

    /// A module path holds no '@': a go proxy takes a label before @v or
    /// @latest, at any place, for no module (a 404, nothing asked of the
    /// upstream), and a group asking a proxy member whether it has one
    /// asks its upstream nothing either.
    #[test]
    fn go_labels_name_no_module() {
        for p in [
            "@x/example.com/hello/@v/list",
            "@x/example.com/hello/@latest",
            "@x/example.com/hello/@v/v1.0.0.zip",
            "example.com/@x/hello/@v/v1.0.0.info",
            "example.com/hello/@x/@v/list",
            "@x/@latest",
        ] {
            let rel: Vec<&str> = p.split('/').collect();
            assert!(classify("go", &v(&rel)).is_none(), "{p} names a module");
        }
        for name in ["@x/example.com/hello", "example.com/@x/hello", "@x"] {
            assert_eq!(name_doc("go", name), None, "{name} names a module");
        }
        let a = classify("go", &v(&["example.com", "hello", "@v", "list"])).unwrap();
        assert_eq!(a.name, "example.com/hello");
        assert_eq!(
            name_doc("go", "example.com/hello").as_deref(),
            Some("example.com/hello/@v/list")
        );
    }

    /// A cargo proxy's download is kept under its path with each segment
    /// encoded, as every other path is (where it is asked for upstream
    /// is pkgpod-cargo's rules', and tests).
    #[test]
    fn cargo_downloads_are_asked_for_encoded() {
        let a = classify(
            "cargo",
            &v(&[
                "api",
                "v1",
                "crates",
                "Hello_pod",
                "1.0.0+b#x?y",
                "download",
            ]),
        )
        .unwrap();
        assert_eq!(
            (a.path.as_str(), a.name.as_str(), a.version.as_str()),
            (
                "api/v1/crates/hello_pod/1.0.0+b%23x%3Fy/download",
                "hello_pod",
                "1.0.0+b#x?y"
            )
        );
    }

    /// A cargo name that is not a crate name (one not ASCII, which an
    /// index path cut by bytes would split inside a character; a '?',
    /// a newline, a leading digit, a device name) names no index file
    /// and no download at a proxy, and a group asking a proxy member
    /// for it asks nothing.
    #[test]
    fn cargo_names_that_are_no_crate_names_name_nothing() {
        for (name, at) in [
            ("éa", &["3", "é"][..]),
            ("aéb", &["a", "b"][..]),
            ("éab", &["é", "ab"][..]),
            ("a?b", &["3", "a"][..]),
            ("he\nllo", &["he", "\nl"][..]),
            ("1abc", &["1a", "bc"][..]),
            ("nul", &["3", "n"][..]),
        ] {
            let mut index = vec!["index"];
            index.extend_from_slice(at);
            index.push(name);
            assert_eq!(classify("cargo", &v(&index)), None, "{name:?}: index");
            let dl = ["api", "v1", "crates", name, "1.0.0", "download"];
            assert_eq!(classify("cargo", &v(&dl)), None, "{name:?}: download");
            assert_eq!(name_doc("cargo", name), None, "{name:?}: a group's lookup");
        }
    }

    /// A group asks a proxy member for a package at the path the proxy
    /// keeps its own request for it under, each segment encoded as a
    /// request's is: one cache row, and no byte of the name raw in the
    /// upstream's URL. (A cargo name is a crate name, which encoding
    /// leaves as it is; one that is not names nothing, as
    /// cargo_names_that_are_no_crate_names_name_nothing says.)
    #[test]
    fn a_proxy_keys_a_group_s_lookup_as_its_own_request() {
        for (format, rel, name, path) in [
            (
                "maven",
                &["org", "a?b", "hello", "maven-metadata.xml"][..],
                "org/a?b/hello",
                "org/a%3Fb/hello/maven-metadata.xml",
            ),
            (
                "pypi",
                &["simple", "He\nllo"][..],
                "he\nllo",
                "simple/he%0Allo/",
            ),
            (
                "cargo",
                &["index", "he", "ll", "hello_pod"][..],
                "hello_pod",
                "index/he/ll/hello_pod",
            ),
        ] {
            let a = classify(format, &v(rel)).unwrap();
            assert_eq!(a.path, path, "{format}: the proxy's own request");
            assert_eq!(
                name_doc(format, name).as_deref(),
                Some(path),
                "{format}: a group's lookup"
            );
        }
    }

    /// A proxy asks its upstream for a name as it was asked, encoded: a
    /// newline is not dropped (asking for another name), a '?' or '#'
    /// does not cut the path, a '%' is not read again. A pypi project's
    /// page, for itself or for a file, a cargo download of a version its
    /// index has, and what a group asks a pypi or maven member for. A
    /// cargo name that is not a crate name (a '?' or a newline in it) is
    /// not asked for at all: not by the proxy, for itself or for a
    /// download, nor by a group of it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_proxy_asks_its_upstream_for_names_encoded() {
        let (_d, app) = app();
        let asked = Arc::new(Mutex::new(Vec::<String>::new()));
        let asked2 = asked.clone();
        let at = Arc::new(OnceLock::<String>::new());
        let at2 = at.clone();
        let up = stub(move |_, path, c| {
            asked2.lock().unwrap().push(path.to_string());
            if path == "/cargo/config.json" {
                let dl = format!("{}cargo/dl", at2.get().cloned().unwrap_or_default());
                return reply(c, "200 OK", json!({ "dl": dl }).to_string().as_bytes());
            }
            if path == "/cargo/he/ll/hello" {
                let line = json!({"name": "hello", "vers": "1.0.0#x", "cksum": "0".repeat(64)});
                return reply(c, "200 OK", format!("{line}\n").as_bytes());
            }
            reply(c, "404 Not Found", b"")
        });
        at.set(up.clone()).unwrap();
        for (p, g, f) in [
            ("pyp", "gpy", "pypi"),
            ("mvp", "gmv", "maven"),
            ("cgp", "gcg", "cargo"),
        ] {
            proxy_repo(&app, p, f, &format!("{up}{f}/"));
            let g = pkgpod_engine::NewRepo {
                name: g.into(),
                format: f.into(),
                kind: pkgpod_engine::Kind::Group,
                storage: None,
                settings: json!({"members": [p], "visibility": "public"}),
            };
            app.engine.create_repo(g, "test").unwrap();
        }
        let mut bad = Vec::new();
        for (path, want) in [
            ("/pyp/simple/he%0Allo/", "/pypi/he%0Allo/"),
            ("/pyp/simple/a%3Fb/", "/pypi/a%3Fb/"),
            ("/pyp/files/c%23d/c-1.0.tar.gz", "/pypi/c%23d/"),
            ("/gpy/simple/e%25f/", "/pypi/e%25f/"),
            (
                "/gmv/org/a%3Fb/hello/maven-metadata.xml",
                "/maven/org/a%3Fb/hello/maven-metadata.xml",
            ),
            (
                "/cgp/api/v1/crates/hello/1.0.0%23x/download",
                "/cargo/dl/hello/1.0.0%23x/download",
            ),
        ] {
            asked.lock().unwrap().clear();
            let (st, _) = get(&app, path).await;
            let got = asked.lock().unwrap().clone();
            if st != 404 || !got.iter().any(|p| p == want) {
                bad.push(format!("{path}: {st}, asked {got:?}, not {want}"));
            }
        }
        for path in [
            "/cgp/index/a%3F/b%3F/a%3Fb%3Fc",
            "/gcg/index/he/%0Al/he%0Allo",
            "/gcg/api/v1/crates/he%0Allo/1.0.0/download",
            "/cgp/api/v1/crates/x%0Ay/1.0.0/download",
        ] {
            asked.lock().unwrap().clear();
            let (st, _) = get(&app, path).await;
            let got = asked.lock().unwrap().clone();
            if st != 404 || !got.is_empty() {
                bad.push(format!("{path}: {st}, asked {got:?}, not nothing"));
            }
        }
        assert!(bad.is_empty(), "{bad:#?}");
    }

    /// A prefetch reads its paths as a request's are read: an encoded
    /// slash separates and empty segments go, and a path the server
    /// refuses (a '.' or '..' segment, a NUL, a backslash, bytes not
    /// UTF-8) is refused, asking the upstream nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_proxy_prefetch_reads_paths_as_requests_are_read() {
        let (_d, app) = app();
        let asked = Arc::new(Mutex::new(Vec::<String>::new()));
        let asked2 = asked.clone();
        let up = stub(move |_, path, c| {
            asked2.lock().unwrap().push(path.to_string());
            reply(c, "404 Not Found", b"")
        });
        let go = proxy_repo(&app, "pfgo", "go", &format!("{up}go/"));
        let files = proxy_repo(&app, "pffiles", "files", &format!("{up}files/"));
        let none = "not a file or document of this format";
        let refused = "not a path: '.', '..', a NUL, a backslash or bytes not UTF-8 in it";
        let state = |got: Vec<Value>| -> Vec<(String, String)> {
            got.iter()
                .map(|g| {
                    let s = |k: &str| g[k].as_str().unwrap().to_string();
                    (s("path"), s("state"))
                })
                .collect()
        };
        for (r, cases) in [
            (
                &go,
                &[
                    // A label once the encoded slash separates: no module.
                    ("example.com%2F@x/hello/@v/list", none),
                    ("example.com/../hello/@v/list", refused),
                    ("example.com/%2e%2e/hello/@v/list", refused),
                    ("./example.com/hello/@v/list", refused),
                    ("example.com/a%00b/@v/list", refused),
                    ("example.com/a%5Cb/@v/list", refused),
                    ("example.com/%FF/@v/list", refused),
                ][..],
            ),
            (&files, &[("../x", refused), ("a/%2E/b", refused)][..]),
        ] {
            let paths: Vec<String> = cases.iter().map(|c| c.0.to_string()).collect();
            let want: Vec<(String, String)> = cases
                .iter()
                .map(|(p, s)| (p.to_string(), s.to_string()))
                .collect();
            assert_eq!(state(prefetch(&app, r, &paths).await.unwrap()), want);
        }
        assert_eq!(*asked.lock().unwrap(), Vec::<String>::new(), "asked");
        // Read as the server reads a request: the same module.
        let paths = v(&[
            "example.com%2Fhello/@v/list",
            "/example.com//hello/@v/list/",
        ]);
        let path = "example.com/hello/@v/list";
        assert_eq!(
            state(prefetch(&app, &go, &paths).await.unwrap()),
            vec![(path.to_string(), "not upstream".to_string()); 2]
        );
        let got = asked.lock().unwrap().clone();
        assert!(
            !got.is_empty() && got.iter().all(|p| p == "/go/example.com/hello/@v/list"),
            "{got:?}"
        );
    }

    /// The messages of the warnings logged on the thread it is the
    /// subscriber of (a request through the router is served on the
    /// test's own).
    #[derive(Clone, Default)]
    pub(crate) struct Warned(pub(crate) Arc<Mutex<Vec<String>>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Warned {
        fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
            struct Message(String);
            impl tracing::field::Visit for Message {
                fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                    if f.name() == "message" {
                        self.0 = format!("{v:?}");
                    }
                }
            }
            if *e.metadata().level() == tracing::Level::WARN {
                let mut m = Message(String::new());
                e.record(&mut m);
                self.0.lock().unwrap().push(m.0);
            }
        }
    }

    /// A proxy's failures are logged once a while for each kind: one of
    /// another kind (another status too) within the period is, one of
    /// the same kind is not, and the same kind is again once the period
    /// from the one logged ended, however many were not meanwhile, with
    /// how many those were.
    #[test]
    fn proxy_log_tells_each_kind_once_a_while() {
        let marks = Mutex::new(HashMap::new());
        let told = |repo: &str, kind: Failure, now: i64| tell(&marks, repo, kind, now);
        let (t, q) = (1000, QUIET_SECS);
        assert_eq!(told("p", Failure::Answered(503), t), Some(0));
        assert_eq!(told("p", Failure::Digest, t + 1), Some(0), "another kind");
        assert_eq!(
            told("p", Failure::Answered(500), t + 1),
            Some(0),
            "another status"
        );
        assert_eq!(told("p", Failure::Answered(503), t + 2), None, "the same");
        assert_eq!(told("p", Failure::Answered(503), t + q - 1), None);
        assert_eq!(
            told("q", Failure::Answered(503), t + q - 1),
            Some(0),
            "another proxy"
        );
        assert_eq!(
            told("p", Failure::Answered(503), t + q),
            Some(2),
            "the period from the one logged over, not put off by the rest"
        );
        assert_eq!(told("p", Failure::Answered(503), t + q + 1), None);
        assert_eq!(
            told("p", Failure::Answered(503), t + 9 * q),
            Some(1),
            "a count is told with the next line of its kind"
        );
        assert_eq!(told("p", Failure::Digest, t + 9 * q), Some(0));
    }

    /// A proxy's 502s are logged by kind of failure: while its upstream
    /// answers an error, which is logged once, a document not JSON and a
    /// tarball not its digest are logged as they come.
    #[tokio::test]
    async fn proxy_log_tells_a_later_failure_of_another_kind() {
        use tracing_subscriber::layer::SubscriberExt;
        let w = Warned::default();
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(w.clone()));
        let (_d, app) = app();
        let base = Arc::new(OnceLock::<String>::new());
        let up = stub({
            let base = base.clone();
            move |_, path, c| match path {
                "/acme" => reply(c, "503 Service Unavailable", b""),
                "/hello" => {
                    let up = base.get().unwrap();
                    let doc = json!({"name": "hello", "versions": {"1.0.0": {"dist": {
                        "tarball": format!("{up}hello/-/hello-1.0.0.tgz"),
                        "shasum": "0000000000000000000000000000000000000000",
                    }}}});
                    reply(c, "200 OK", doc.to_string().as_bytes())
                }
                "/hello/-/hello-1.0.0.tgz" | "/nojson" => reply(c, "200 OK", b"hello"),
                _ => reply(c, "404 Not Found", b""),
            }
        });
        base.set(up.clone()).unwrap();
        proxy_repo(&app, "plog", "npm", &up);
        for p in [
            "/plog/acme",
            "/plog/acme",
            "/plog/hello/-/hello-1.0.0.tgz",
            "/plog/acme",
            "/plog/nojson",
        ] {
            assert_eq!(get(&app, p).await.0, 502, "{p}");
        }
        // Escaped as the log escapes it (a quote too).
        let said = |why: &str| {
            format!(
                "plog: its upstream could not be asked: {}",
                why.escape_debug()
            )
        };
        let got: Vec<String> =
            w.0.lock()
                .unwrap()
                .iter()
                .filter(|m| m.starts_with("plog: "))
                .cloned()
                .collect();
        assert_eq!(
            got,
            [
                said(&format!(
                    "the upstream answered 503 Service Unavailable for {up}acme"
                )),
                said(&format!(
                    "{up}hello/-/hello-1.0.0.tgz: its digest is not the one the upstream's metadata gives"
                )),
                said("the upstream's document is not JSON"),
            ]
        );
    }

    /// An app of its own, in a directory that goes with it.
    pub(crate) fn app() -> (tempfile::TempDir, Arc<App>) {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        (d, app)
    }

    /// A public proxy `name` of `upstream`, whose metadata is old at once,
    /// made by a server admin (its upstream, a stub on the loopback, is
    /// reached).
    pub(crate) fn proxy_repo(app: &App, name: &str, format: &str, upstream: &str) -> RepoInfo {
        let n = pkgpod_engine::NewRepo {
            name: name.into(),
            format: format.into(),
            kind: pkgpod_engine::Kind::Proxy,
            storage: None,
            settings: json!({"upstream": upstream, "metadata_minutes": 0, "visibility": "public"}),
        };
        app.engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap()
    }

    /// A stand-in upstream at the address returned: `answer` writes the
    /// reply to the `n`th request (from 1) for a path.
    pub(crate) fn stub(
        answer: impl Fn(usize, &str, &mut std::net::TcpStream) + Send + Sync + 'static,
    ) -> String {
        use std::io::BufRead;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let answer = Arc::new(answer);
        let asked = Arc::new(Mutex::new(HashMap::<String, usize>::new()));
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let (answer, asked) = (answer.clone(), asked.clone());
                std::thread::spawn(move || {
                    let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                    let mut line = String::new();
                    if r.read_line(&mut line).is_err() {
                        return;
                    }
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).is_err() || h.trim().is_empty() {
                            break;
                        }
                    }
                    let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                    let n = {
                        let mut a = asked.lock().unwrap();
                        let n = a.entry(path.clone()).or_default();
                        *n += 1;
                        *n
                    };
                    answer(n, &path, &mut c);
                });
            }
        });
        format!("http://127.0.0.1:{port}/")
    }

    /// Writes a whole reply: `head` is its status and header lines.
    pub(crate) fn reply(c: &mut std::net::TcpStream, head: &str, body: &[u8]) {
        use std::io::Write;
        let _ = c.write_all(
            format!(
                "HTTP/1.1 {head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        );
        let _ = c.write_all(body);
    }

    /// What the server answers to GET `path`: status and body.
    pub(crate) async fn get(app: &Arc<App>, path: &str) -> (u16, Vec<u8>) {
        use tower::ServiceExt;
        let req = axum::http::Request::builder()
            .uri(path)
            .header(header::HOST, "localhost")
            .body(Body::empty())
            .unwrap();
        let resp = crate::serving::router(app.clone())
            .oneshot(req)
            .await
            .unwrap();
        let st = resp.status().as_u16();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
        (st, body.unwrap().to_vec())
    }

    /// What the server answers to `method` `path`: status, the length it
    /// says (if it says one) and the body.
    async fn fetch(app: &Arc<App>, method: Method, path: &str) -> (u16, Option<String>, Vec<u8>) {
        use tower::ServiceExt;
        let req = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "localhost")
            .body(Body::empty())
            .unwrap();
        let resp = crate::serving::router(app.clone())
            .oneshot(req)
            .await
            .unwrap();
        let st = resp.status().as_u16();
        let len = resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .map(|v| v.to_str().unwrap().to_string());
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
        (st, len, body.unwrap().to_vec())
    }

    /// Whether proxy `repo` holds a path for a late answer.
    pub(crate) fn holds(repo: &str) -> bool {
        late().lock().unwrap().iter().any(|(r, _)| r == repo)
    }

    /// Writes a reply's head, and then `body` with no length said (the
    /// connection closed after it): read as it comes, and counted.
    fn reply_unsized(c: &mut std::net::TcpStream, body: &[u8]) {
        use std::io::Write;
        let _ = c.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
        let _ = c.write_all(body);
    }

    /// Whether proxy `repo`'s failure of kind `kind` was logged.
    fn logged(repo: &str, kind: Failure) -> bool {
        failing()
            .lock()
            .unwrap()
            .contains_key(&(repo.to_string(), kind))
    }

    /// A document is fetched up to [`MAX_META`], not a file's 4 GiB: one
    /// whose length says more is not read, nothing is kept, and its proxy
    /// answers as when its upstream could not be asked: 502 (logged as
    /// what cannot be used), or the copy it had, as it was.
    #[tokio::test(flavor = "multi_thread")]
    async fn caps_a_proxy_s_metadata_past_256_mib_is_not_read() {
        use pkgpod_proto::rules::MAX_META;
        let (_d, app) = app();
        let up = stub(|n, path, c| {
            use std::io::Write;
            if path != "/hello" && path != "/acme" {
                return reply(c, "404 Not Found", b"");
            }
            if n == 1 && path == "/acme" {
                let doc = json!({"name": "acme", "versions": {}});
                return reply(c, "200 OK", doc.to_string().as_bytes());
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                MAX_META + 1
            );
            let _ = c.write_all(head.as_bytes());
        });
        proxy_repo(&app, "capmeta", "npm", &up);
        assert_eq!(get(&app, "/capmeta/hello").await.0, 502);
        assert!(logged("capmeta", Failure::Unusable));
        assert!(app.engine.cache_get("capmeta", "hello").unwrap().is_none());
        assert_eq!(get(&app, "/capmeta/acme").await.0, 200);
        let kept = app.engine.cache_get("capmeta", "acme").unwrap().unwrap();
        let (st, body) = get(&app, "/capmeta/acme").await;
        assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
        let now = app.engine.cache_get("capmeta", "acme").unwrap().unwrap();
        assert_eq!((now.sha256, now.fetched), (kept.sha256, kept.fetched));
    }

    /// cargo's upstream config.json is fetched up to 64 KiB: one larger,
    /// its length not said, is read no further, nothing is kept, and the
    /// download that needs it is the proxy's 502, logged as what cannot
    /// be used (it was logged as the server's own failure). One of 64
    /// KiB is read.
    #[tokio::test(flavor = "multi_thread")]
    async fn caps_cargo_s_upstream_config_past_64_kib_is_not_read() {
        use pkgpod_cargo::rules::MAX_CONFIG;
        use sha2::Digest as _;
        let (_d, app) = app();
        let at = Arc::new(OnceLock::<String>::new());
        let at2 = at.clone();
        let krate = b"hello crate".to_vec();
        let sum: String = sha2::Sha256::digest(&krate)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let up = stub(move |_, path, c| {
            let (dir, rest) = path[1..].split_once('/').unwrap_or(("", ""));
            match rest {
                "config.json" => {
                    let dl = format!("{}dl", at2.get().unwrap());
                    let mut cfg = json!({ "dl": dl }).to_string().into_bytes();
                    let size = MAX_CONFIG + u64::from(dir == "big");
                    cfg.resize(size as usize, b' ');
                    reply_unsized(c, &cfg)
                }
                "he/ll/hello" => {
                    let line = json!({"name": "hello", "vers": "1.0.0", "cksum": sum});
                    reply(c, "200 OK", format!("{line}\n").as_bytes())
                }
                "hello/1.0.0/download" => reply(c, "200 OK", &krate),
                _ => reply(c, "404 Not Found", b""),
            }
        });
        at.set(up.clone()).unwrap();
        proxy_repo(&app, "capcfgfit", "cargo", &format!("{up}fit/"));
        proxy_repo(&app, "capcfgbig", "cargo", &format!("{up}big/"));
        let dl = "api/v1/crates/hello/1.0.0/download";
        let (st, body) = get(&app, &format!("/capcfgfit/{dl}")).await;
        assert_eq!((st, body.as_slice()), (200, &b"hello crate"[..]));
        assert_eq!(get(&app, &format!("/capcfgbig/{dl}")).await.0, 502);
        assert!(logged("capcfgbig", Failure::Unusable));
        assert!(!logged("capcfgbig", Failure::Here));
        for p in ["upstream/config.json", dl] {
            assert!(
                app.engine.cache_get("capcfgbig", p).unwrap().is_none(),
                "{p}"
            );
        }
    }

    /// A maven proxy peeks at the `.sha1` beside a file up to 4 KiB, by a
    /// side fetch that keeps it nowhere (a request for it asks the
    /// upstream as any), or from what a request for it kept. 4 KiB that
    /// names another digest refuses the file; one larger, its length not
    /// said, is read no further, and the file is fetched as it comes, as
    /// where the upstream has no `.sha1` (a request for it is the proxy's
    /// 502).
    #[tokio::test(flavor = "multi_thread")]
    async fn caps_a_maven_sha1_is_peeked_up_to_4_kib_by_a_side_fetch() {
        use sha1::Digest as _;
        let (_d, app) = app();
        let jar = b"hello jar".to_vec();
        let good: String = sha1::Sha1::digest(&jar)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let asked = Arc::new(Mutex::new(Vec::<String>::new()));
        let (asked2, jar2) = (asked.clone(), jar.clone());
        let up = stub(move |_, path, c| {
            asked2.lock().unwrap().push(path.to_string());
            let a = path.split('/').nth(3).unwrap_or("");
            if path.ends_with(".jar") {
                return reply(c, "200 OK", &jar2);
            }
            if !path.ends_with(".jar.sha1") {
                return reply(c, "404 Not Found", b"");
            }
            let mut sum = match a {
                "good" => format!("{good}  good-1.0.0.jar\n"),
                _ => "0".repeat(40),
            }
            .into_bytes();
            let size = match a {
                "big" => MAX_PEEK + 1,
                "fit" => MAX_PEEK,
                _ => sum.len() as u64,
            };
            sum.resize(size as usize, b' ');
            reply_unsized(c, &sum)
        });
        proxy_repo(&app, "capsha", "maven", &up);
        let p = |a: &str, ext: &str| format!("org/acme/{a}/1.0.0/{a}-1.0.0.{ext}");
        let at = |a: &str, ext: &str| format!("/capsha/{}", p(a, ext));
        let times = |path: String| {
            let asked = asked.lock().unwrap();
            asked.iter().filter(|p| **p == format!("/{path}")).count()
        };
        assert_eq!(get(&app, &at("good", "jar")).await, (200, jar.clone()));
        let kept = app.engine.cache_get("capsha", &p("good", "jar.sha1"));
        assert!(kept.unwrap().is_none(), "the .sha1 peeked at is kept");
        assert_eq!(times(p("good", "jar.sha1")), 1);
        assert_eq!(get(&app, &at("good", "jar.sha1")).await.0, 200);
        assert_eq!(times(p("good", "jar.sha1")), 2);
        // Kept by a request for it: read from there.
        assert_eq!(get(&app, &at("kept", "jar.sha1")).await.0, 200);
        assert_eq!(get(&app, &at("kept", "jar")).await.0, 502);
        assert_eq!(times(p("kept", "jar.sha1")), 1);
        assert_eq!(get(&app, &at("fit", "jar")).await.0, 502);
        assert_eq!(get(&app, &at("big", "jar")).await, (200, jar.clone()));
        let big = app.engine.cache_get("capsha", &p("big", "jar.sha1"));
        assert!(big.unwrap().is_none());
        assert_eq!(get(&app, &at("big", "jar.sha1")).await.0, 502);
    }

    /// What the upstream sends late for a kept file that could not be
    /// kept (larger than any file kept, or the store refusing it) is not
    /// read on to its end, and its path is not held meanwhile.
    #[tokio::test(flavor = "multi_thread")]
    async fn late_files_that_cannot_be_kept_are_not_read() {
        use std::time::Instant;
        for (name, length) in [("late-big", Some(MAX_FILE + 1)), ("late-refused", None)] {
            let (_d, app) = app();
            // How long after its header the late answer was cut off.
            let cut = Arc::new(Mutex::new(None));
            let cut2 = cut.clone();
            let up = stub(move |n, _, c| {
                use std::io::Write;
                if n == 1 {
                    return reply(c, "200 OK\r\nETag: \"o\"", b"OLD");
                }
                std::thread::sleep(Duration::from_secs(6));
                let mut head =
                    "HTTP/1.1 200 OK\r\nETag: \"n\"\r\nConnection: close\r\n".to_string();
                if let Some(n) = length {
                    head += &format!("Content-Length: {n}\r\n");
                }
                head += "\r\n";
                let t = Instant::now();
                let _ = c.write_all(head.as_bytes());
                // Slowly, for half a minute at most.
                while t.elapsed() < Duration::from_secs(30) {
                    if c.write_all(&[0; 64 << 10]).is_err() {
                        *cut2.lock().unwrap() = Some(t.elapsed());
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            });
            let r = proxy_repo(&app, name, "files", &up);
            let path = format!("/{name}/f.txt");
            assert_eq!(get(&app, &path).await, (200, b"OLD".to_vec()), "{name}");
            if length.is_none() {
                // The store cannot start a file.
                let tmp = r.storage_path.join("store").join("tmp");
                std::fs::remove_dir_all(&tmp).unwrap();
                std::fs::write(&tmp, "").unwrap();
            }
            let t = Instant::now();
            assert_eq!(get(&app, &path).await, (200, b"OLD".to_vec()), "{name}");
            assert!(t.elapsed() < Duration::from_secs(6), "{name}");
            while cut.lock().unwrap().is_none() {
                assert!(
                    t.elapsed() < Duration::from_secs(20),
                    "{name}: the late answer is read on"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(
                cut.lock().unwrap().unwrap() < Duration::from_secs(5),
                "{name}"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(!holds(name), "{name}: the path is held");
        }
    }

    /// Requests for a document while the upstream is asked for it again
    /// follow that one fetch, the upstream asked once for them all: each
    /// is served what is kept once it waited a few seconds, one after the
    /// first timed out at once, without asking; and the late answer is
    /// kept. (Which answer wins where two fetches race is the order they
    /// were sent in: the coordinator's table, C4 and C5.)
    #[tokio::test(flavor = "multi_thread")]
    async fn meta_fetch_requests_meanwhile_follow_one_late_fetch() {
        use std::time::Instant;
        let (_d, app) = app();
        let answered = Arc::new(Mutex::new(false));
        let answered2 = answered.clone();
        let up = stub(move |n, path, c| {
            if path != "/example.com/m/@v/list" {
                return reply(c, "404 Not Found", b"");
            }
            match n {
                1 => reply(c, "200 OK", b"v1.0.0\n"),
                2 => {
                    std::thread::sleep(Duration::from_secs(8));
                    reply(c, "200 OK", b"v1.1.0\n");
                    *answered2.lock().unwrap() = true;
                }
                _ => reply(c, "200 OK", b"v1.2.0\n"),
            }
        });
        let name = "late-follow";
        proxy_repo(&app, name, "go", &up);
        let path = format!("/{name}/example.com/m/@v/list");
        assert_eq!(get(&app, &path).await.1, b"v1.0.0\n");
        let asked = |app: &Arc<App>, path: &String| {
            let (app, path) = (app.clone(), path.clone());
            tokio::spawn(async move {
                let t = Instant::now();
                (get(&app, &path).await, t.elapsed())
            })
        };
        let t = Instant::now();
        let a = asked(&app, &path);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let b = asked(&app, &path);
        for (who, r) in [("a", a), ("b", b)] {
            let ((st, body), took) = r.await.unwrap();
            assert_eq!((st, body.as_slice()), (200, &b"v1.0.0\n"[..]), "{who}");
            assert!(took < Duration::from_secs(7), "{who}: {took:?}");
        }
        // The fetch known slow: served at once, nothing asked.
        let ((st, body), took) = asked(&app, &path).await.unwrap();
        assert_eq!((st, body.as_slice()), (200, &b"v1.0.0\n"[..]));
        assert!(took < Duration::from_secs(1), "{took:?}");
        assert!(t.elapsed() < Duration::from_secs(8), "answered late");
        while !*answered.lock().unwrap() {
            assert!(t.elapsed() < Duration::from_secs(20), "no late answer");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // Kept, once it landed; the upstream asked once in all for it.
        let late = Some(Digest::of(b"v1.1.0\n"));
        let at = "example.com/m/@v/list";
        while app.engine.cache_get(name, at).unwrap().unwrap().sha256 != late {
            assert!(
                t.elapsed() < Duration::from_secs(20),
                "the late answer not kept"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Asked again (its metadata is old at once): the upstream answers.
        assert_eq!(get(&app, &path).await, (200, b"v1.2.0\n".to_vec()));
    }

    /// A late answer whose body is slow to come holds its path a minute
    /// at most, as promised: then the upstream is asked again.
    #[tokio::test(start_paused = true)]
    async fn a_late_answer_holds_its_path_a_minute_at_most() {
        let headers = tokio::time::sleep(STALE_WAIT + Duration::from_secs(1));
        let then = |()| async {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            true
        };
        assert!(waited("late-hold", "f", headers, then).await.is_none());
        assert!(holds("late-hold"));
        tokio::time::sleep(Duration::from_secs(QUIET_SECS as u64 + 1)).await;
        assert!(!holds("late-hold"), "held while the body comes");
    }

    /// A proxy's HEAD says the length its GET has, and sends no body:
    /// each format's documents and files, before they are kept and
    /// after, read directly or through a group, and a files proxy's
    /// directory. A file not kept whose upstream says no length says
    /// none, as its GET (streamed as it comes) says none, not 0.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_proxy_head_says_the_get_s_length() {
        let (_d, app) = app();
        // The stub's own address, for the URLs its documents give.
        let at = Arc::new(OnceLock::<String>::new());
        let at2 = at.clone();
        let up = stub(move |_, path, c| {
            let base = at2.get().cloned().unwrap_or_default();
            let tgz = format!("{base}npm/hello/-/hello-1.0.0.tgz");
            let body = match path {
                "/npm/hello" => json!({
                    "name": "hello",
                    "dist-tags": {"latest": "1.0.0"},
                    "versions": {"1.0.0": {"name": "hello", "version": "1.0.0",
                                           "dist": {"tarball": tgz}}},
                })
                .to_string(),
                "/npm/hello/-/hello-1.0.0.tgz" => "hello tarball".into(),
                "/pypi/hello/" => json!({
                    "meta": {"api-version": "1.0"},
                    "name": "hello",
                    "files": [{"filename": "hello-1.0.0.tar.gz", "url": "hello-1.0.0.tar.gz",
                               "hashes": {}}],
                })
                .to_string(),
                "/pypi/hello/hello-1.0.0.tar.gz" => "hello sdist".into(),
                "/go/example.com/hello/@v/list" => "v1.0.0\n".into(),
                "/go/example.com/hello/@v/v1.0.0.mod" => "module example.com/hello\n".into(),
                "/maven/org/acme/hello/maven-metadata.xml" => {
                    "<metadata><groupId>org.acme</groupId><artifactId>hello</artifactId></metadata>\n"
                        .into()
                }
                "/maven/org/acme/hello/1.0.0/hello-1.0.0.jar" => "hello jar".into(),
                "/cargo/config.json" => json!({"dl": format!("{base}cargo/dl")}).to_string(),
                "/cargo/he/ll/hello" => {
                    "{\"name\":\"hello\",\"vers\":\"1.0.0\",\"deps\":[],\"features\":{}}\n".into()
                }
                "/cargo/dl/hello/1.0.0/download" => "hello crate".into(),
                "/files/a.txt" => "hello file\n".into(),
                "/files/dir/" => "<a href=\"a.txt\">a.txt</a>\n".into(),
                "/files/nolen.txt" => {
                    // No length, by HEAD or GET: the body ends with the
                    // connection.
                    use std::io::Write;
                    let _ = c.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nno length\n");
                    return;
                }
                _ => return reply(c, "404 Not Found", b""),
            };
            reply(c, "200 OK", body.as_bytes())
        });
        at.set(up.clone()).unwrap();
        for f in ["npm", "pypi", "go", "maven", "cargo", "files"] {
            proxy_repo(&app, &format!("p{f}"), f, &format!("{up}{f}/"));
        }
        let g = pkgpod_engine::NewRepo {
            name: "gnpm".into(),
            format: "npm".into(),
            kind: pkgpod_engine::Kind::Group,
            storage: None,
            settings: json!({"members": ["pnpm"], "visibility": "public"}),
        };
        app.engine.create_repo(g, "test").unwrap();
        let mut bad = Vec::new();
        for path in [
            "/pnpm/hello",
            "/pnpm/hello/-/hello-1.0.0.tgz",
            "/gnpm/hello",
            "/ppypi/simple/hello/",
            "/ppypi/files/hello/hello-1.0.0.tar.gz",
            "/pgo/example.com/hello/@v/list",
            "/pgo/example.com/hello/@v/v1.0.0.mod",
            "/pmaven/org/acme/hello/maven-metadata.xml",
            "/pmaven/org/acme/hello/1.0.0/hello-1.0.0.jar",
            "/pcargo/index/he/ll/hello",
            "/pcargo/api/v1/crates/hello/1.0.0/download",
            "/pfiles/a.txt",
            "/pfiles/dir/",
            "/pfiles/nolen.txt",
        ] {
            // Not kept yet, then kept (a file not kept is asked of the
            // upstream by HEAD).
            let first = fetch(&app, Method::HEAD, path).await;
            let (st, len, body) = fetch(&app, Method::GET, path).await;
            assert_eq!(st, 200, "GET {path}: {}", String::from_utf8_lossy(&body));
            assert!(!body.is_empty(), "GET {path}");
            let then = fetch(&app, Method::HEAD, path).await;
            // The file of no length: its GET says none, and so does its
            // HEAD until it is kept (then it is served as any kept file).
            let n = Some(body.len().to_string());
            let unsaid = (path == "/pfiles/nolen.txt").then_some(None);
            assert_eq!(len, unsaid.clone().unwrap_or(n.clone()), "GET {path}");
            for (when, h, n) in [
                ("before", first, unsaid.unwrap_or(n.clone())),
                ("after", then, n),
            ] {
                if h != (200, n, Vec::new()) {
                    bad.push(format!("HEAD {path} {when}: {h:?}, GET {}", body.len()));
                }
            }
        }
        assert!(bad.is_empty(), "{bad:#?}");
    }

    /// A prefetch whose proxy is deleted and made again under its name
    /// once the caller is checked: its row, written as the fetch ends, is
    /// not in the new proxy's Activity.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deleted_proxys_prefetch_is_not_in_a_new_ones_activity() {
        let (_d, app) = app();
        let up = "http://127.0.0.1:9/";
        proxy_repo(&app, "p", "files", up);
        let ops = app.auth.create_user("ops", "ops-password", true).unwrap();
        let again = Arc::new(Mutex::new(None));
        let (a, g) = (app.clone(), again.clone());
        *app.checked.lock().unwrap() = Some(Arc::new(move |repo: &str| {
            let mut g = g.lock().unwrap();
            if g.is_none() {
                a.delete_repo(repo, "test", false).unwrap();
                *g = Some(proxy_repo(&a, repo, "files", up));
            }
        }));
        let res = crate::api::cache_change(
            axum::extract::State(app.clone()),
            crate::api::Who(crate::auth::Caller {
                user: Some(ops),
                scope: None,
            }),
            axum::extract::Path(("p".to_string(), "prefetch".to_string())),
            axum::Json(crate::api::CacheReq { paths: vec![] }),
        )
        .await;
        *app.checked.lock().unwrap() = None;
        assert!(res.is_ok(), "{res:?}");
        let again = again.lock().unwrap().clone().expect("p made again");
        let shown = app.auth.audit_for("p", again.created, 50).unwrap();
        assert!(
            shown.iter().all(|r| r["action"] != "cache prefetch"),
            "the deleted p's prefetch is in the new p's Activity: {shown:?}"
        );
    }
}
