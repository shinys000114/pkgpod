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
//! public registry, and where `include` has any, only the names it
//! matches (a vendor's registry asked for its own scope alone), each
//! compared in its format's key of a name
//! ([`pkgpod_proto::group::Names`]), as its groups compare them.
//! Downloads count by package and version, as for hosted repositories.
//!
//! What a proxy asks its upstream goes through the server's fetch
//! coordinator (one fetch of a path at a time, which the requests that
//! want it follow) and the Egress: the upstream's host is reached at the
//! reach of who set it, every other host a document or a redirect names
//! at public reach, and the proxy's upstream secret goes to its
//! upstream's own origin alone (see [`crate::fetch`]). A file whose
//! digest the upstream's metadata gives comes from the proxy's
//! `fallbacks` where the upstream fails (see `super::fallback`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pkgpod_base::Digest;
use pkgpod_base::addr::{Address, HttpAddr, Use};
use pkgpod_engine::RepoInfo;
use pkgpod_engine::cache::{CacheKind, CacheRow};
use pkgpod_proto::fetch::{self, Answer, Fault, Follower, Key, Want};
use pkgpod_proto::group::Names;
use pkgpod_proto::rules::{Doc, Failure, Made, Own, ProxyCx, ProxyRules};
use serde_json::{Value, json};

use crate::serving::health::{self, Cause, Event, Outcome};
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
            if self.up.offline {
                return None;
            }
            let from = fetch::From::Url(from_of(self.up, &a).ok()?);
            let key = Key::get(self.r.id, self.up.generation, a.path);
            let bytes = self.app.fetch.side(key, from, None, max).await.ok()??;
            String::from_utf8(bytes.to_vec()).ok()
        })
    }
}

/// A cached document's bytes.
async fn read_bytes(r: &RepoInfo, row: &CacheRow) -> Option<Vec<u8>> {
    let p = r.store().path(row.sha256.as_ref()?);
    tokio::fs::read(p).await.ok()
}

/// A proxy's settings.
#[derive(Clone)]
struct Upstream {
    /// Its upstream's address, in its normal form (ending in `/`).
    base: String,
    /// Its fallbacks' addresses, in order.
    fallbacks: Vec<HttpAddr>,
    /// Its upstream's generation, read with it: what is fetched is kept
    /// for it alone.
    generation: i64,
    ttl: i64,
    /// Which names it asks for, in its format's keys.
    names: Names,
    /// Its format, whose key of a name its `names` compare (none: a
    /// name as it is).
    format: Option<Arc<dyn pkgpod_engine::Format>>,
    /// Its upstream is not asked at all: only what is kept is served.
    offline: bool,
}

impl Upstream {
    /// Proxy `r`'s upstream as it is now, read with its generation (so
    /// that what is fetched from it is never kept for another), and its
    /// other settings as `r` has them.
    async fn of(app: &Arc<App>, r: &RepoInfo) -> std::result::Result<Upstream, Failed> {
        let (app2, id) = (app.clone(), r.id);
        let now =
            pkgpod_proto::client::spawn_blocking(move || crate::fetch::upstream_now(&app2, id))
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
        let format = app.engine.format(&r.format).ok().cloned();
        let n = |k: &str, d: i64| {
            r.settings
                .get(k)
                .and_then(Value::as_i64)
                .unwrap_or(d)
                .max(0)
        };
        Ok(Upstream {
            base: base.to_string(),
            fallbacks: now.fallbacks,
            generation: now.generation,
            ttl: n("metadata_minutes", 30) * 60,
            names: Names::of(r, &|n| format.as_ref().and_then(|f| f.name_key(n))),
            format,
            offline: r.setting_bool("offline"),
        })
    }

    /// Whether package `name` is not asked for: excluded, or not
    /// included where it includes some.
    fn excluded(&self, name: &str) -> bool {
        let key = self.format.as_ref().and_then(|f| f.name_key(name));
        !self.names.asks(key.as_deref().unwrap_or(name))
    }

    /// Package `name` in its format's key (as it is where the format
    /// keeps none): what the proxy's states and first sights name it by.
    fn key(&self, name: &str) -> String {
        self.format
            .as_ref()
            .and_then(|f| f.name_key(name))
            .filter(|k| !k.is_empty())
            .unwrap_or_else(|| name.to_string())
    }
}

/// Checks a proxy of `format` whose settings are being set, `addrs` the
/// addresses among them, parsed for the format's proxies
/// ([`check_settings`]).
pub fn check_addresses(format: &str, addrs: &pkgpod_engine::settings::Addresses) -> Result<()> {
    let fallbacks: Vec<&Address> = addrs.all("fallbacks").collect();
    check_settings(format, addrs.get("upstream"), &fallbacks)
}

/// Checks a proxy of `format` whose settings are being set: its format
/// has proxies, and takes `upstream` (parsed with the settings, for the
/// format's proxies; `None`: none) and `fallbacks`, which only a format
/// whose files' digests are known takes (an OCI registry's are its
/// blobs' and manifests' names).
pub fn check_settings(
    format: &str,
    upstream: Option<&Address>,
    fallbacks: &[&Address],
) -> Result<()> {
    if !crate::registry::get().proxy(format) {
        return Err(Error::Invalid(format!(
            "{format} repositories have no proxies (yet): {}",
            LISTED.join(", ")
        )));
    }
    // What the format refuses itself (a files proxy without upstream:
    // no public default; fallbacks, where it cannot check their files).
    if let Some(rules) = rules(format) {
        rules
            .check_settings(upstream, fallbacks)
            .map_err(Error::Invalid)?;
    }
    Ok(())
}

/// How long a failure that goes on is not told in the log again: a
/// proxy's of one kind ([`tell`]), a group's member's
/// ([`once_a_while`]).
pub(crate) const QUIET_SECS: i64 = 60;

/// Marks `name` in `marks` (names, and until when) until [`QUIET_SECS`]
/// from `now`: whether it was not marked, so that what goes on for a
/// while is told in the log once. Each time renews the mark, and one
/// that ended is remembered for as long again.
pub(crate) fn once_a_while(marks: &Mutex<HashMap<String, i64>>, name: &str, now: i64) -> bool {
    let mut m = marks.lock().unwrap();
    m.retain(|_, until| now < *until + QUIET_SECS);
    m.insert(name.to_string(), now + QUIET_SECS).is_none()
}

/// Of one kind of failure of one proxy: until when the next is not
/// logged, and how many were not since the last that was.
#[derive(Default)]
pub(crate) struct Told {
    until: i64,
    untold: u64,
}

/// What kinds of lines of which proxies were logged a moment ago.
pub(crate) type Marks = Mutex<HashMap<(String, Failure), Told>>;

/// What kinds of failure of which proxies were logged a moment ago
/// (see [`log_failed`]).
fn failing() -> &'static Marks {
    static F: OnceLock<Marks> = OnceLock::new();
    F.get_or_init(Default::default)
}

/// Whether proxy `repo`'s failure of kind `kind` at `now` is logged,
/// as `marks` say: then how many of its kind were not since the last
/// that was. One each [`QUIET_SECS`] for each proxy and kind, the
/// period counted from the one logged: one not logged does not put the
/// next off, so a failure that goes on is told again each period, and
/// one of another kind at once.
pub(crate) fn tell(marks: &Marks, repo: &str, kind: Failure, now: i64) -> Option<u64> {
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
    // Not asked, as it is offline: no failure of its upstream.
    if why.contains(OFFLINE) {
        return;
    }
    if let Some(cause) = Cause::of(kind, why) {
        let mut m = causes().lock().unwrap_or_else(|e| e.into_inner());
        let now = std::time::Instant::now();
        m.retain(|_, (_, at)| {
            now.duration_since(*at) < std::time::Duration::from_secs(QUIET_SECS as u64)
        });
        m.insert(repo.to_string(), (cause, now));
    }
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

/// Why each proxy's upstream failed last, and when, as [`log_failed`]
/// was told it (by proxy name, for a minute): what [`ask`] reads where
/// what is kept is served for want of the upstream's answer.
type Causes = Mutex<HashMap<String, (Cause, std::time::Instant)>>;

fn causes() -> &'static Causes {
    static C: OnceLock<Causes> = OnceLock::new();
    C.get_or_init(Default::default)
}

/// Why proxy `repo`'s upstream failed, as [`log_failed`] was told it
/// since `since`.
fn cause_since(repo: &str, since: std::time::Instant) -> Option<Cause> {
    let m = causes().lock().unwrap_or_else(|e| e.into_inner());
    m.get(repo).filter(|(_, at)| *at >= since).map(|(c, _)| *c)
}

/// What a proxy that is offline answers where nothing is kept: its
/// upstream is not asked.
pub(crate) const OFFLINE: &str = "offline: its upstream is not asked";

/// The answer to `want`, of proxy `name` (where known), as the fetch
/// coordinator gives it (a file's follower ending as `ends` says), told
/// to the proxy's upstream health ([`crate::serving::health`]). Where
/// the proxy is `offline`, its upstream is never asked: what is kept
/// answers, however old; nothing kept fails, as an upstream that could
/// not be asked does ([`OFFLINE`]).
pub(crate) async fn ask(
    app: &App,
    name: Option<&str>,
    want: Want,
    ends: crate::fetch::Ends,
    offline: bool,
) -> Answer {
    let (repo, generation, path) = (want.key.repo, want.key.generation, want.key.path.clone());
    let t0 = pkgpod_base::now();
    let asks = !health::kept_answers(&want, t0);
    if offline {
        let a = match want.have.clone() {
            Some(row) if row.kind == CacheKind::Miss => Answer::Missing,
            Some(row) if !asks => Answer::Fresh(row),
            Some(row) => Answer::Stale(row),
            None => Answer::Failed(Fault::Upstream(Failure::Nowhere, OFFLINE.into())),
        };
        if matches!(a, Answer::Failed(_)) {
            let e = Event::Offline(Outcome::Offline { status: 502 });
            app.upstreams.note(repo, generation, &path, e, t0);
        }
        return a;
    }
    let started = std::time::Instant::now();
    let a = app.fetch.lookup_as(want, ends).await;
    let known = app.upstreams.state(repo);
    // What is kept, served for want of an answer: the failure the log
    // was told meanwhile; else no answer in time, where it was waited
    // for; else the one before (it is quiet).
    let hint = name
        .and_then(|n| cause_since(n, started))
        .or_else(|| (started.elapsed() >= STALE_WAIT).then_some(Cause::TimedOut))
        .or(known.cause);
    let e = health::event(&a, asks, t0, known.failing_since, hint);
    app.upstreams
        .note(repo, generation, &path, e, pkgpod_base::now());
    a
}

/// Reads whether proxy `repo` is offline, with its name, for the
/// lookups that follow ([`crate::serving::health::Health::offline`]):
/// an OCI proxy's, whose lookups are not told its settings. Blocks.
pub(crate) fn read_offline(app: &App, repo: i64) {
    let row: Option<(String, String)> = app
        .db
        .read(|c| {
            use rusqlite::OptionalExtension;
            c.query_row(
                "SELECT name, settings FROM repos WHERE id = ?1",
                [repo],
                |x| Ok((x.get(0)?, x.get(1)?)),
            )
            .optional()
        })
        .ok()
        .flatten();
    if let Some((name, settings)) = row {
        let v: Value = serde_json::from_str(&settings).unwrap_or_default();
        let offline = v["offline"].as_bool().unwrap_or(false);
        app.upstreams.set_offline(repo, name, offline);
    }
}

/// About as long as the coordinator waits for the upstream before it
/// serves what is kept.
const STALE_WAIT: std::time::Duration = std::time::Duration::from_secs(4);

/// Logs that proxy `repo`'s answer of a file it sent as it came from
/// its upstream ended before its end, as `why` says (which names the
/// upstream, and may name its address; control characters escaped): a
/// warning each time, as its client is cut off with no word of why;
/// one whose client left (`left`), or a proxy between them, as info,
/// once a while for each proxy ([`tell`]), as any caller can leave as
/// often as it likes, with how many were not logged since the last.
pub(crate) fn answer_cut(repo: &str, why: &str, left: bool) {
    if !left {
        tracing::warn!("{repo}: {}", why.escape_debug());
        return;
    }
    static LEFT: OnceLock<Marks> = OnceLock::new();
    let marks = LEFT.get_or_init(Default::default);
    // One kind for every leaving.
    let Some(untold) = tell(marks, repo, Failure::Unanswered, pkgpod_base::now()) else {
        return;
    };
    let more = match untold {
        0 => String::new(),
        n => format!(" ({n} more not logged since the last)"),
    };
    tracing::info!("{repo}: {}{more}", why.escape_debug());
}

/// Proxy `repo`'s answer where its upstream could not be asked (not
/// there, an error, or what it sent could not be used: `why`, of kind
/// `kind`): its own 502, `<proxy>: its upstream could not be asked`,
/// one text for every failure and every caller, as a group's is. It
/// names no address, which only those who may write the proxy are
/// shown ([`crate::serving::sees_upstream`]); why is logged
/// ([`log_failed`]).
pub(crate) fn upstream_failed(repo: &str, kind: Failure, why: &str) -> Response {
    if why.contains(OFFLINE) {
        return text(
            StatusCode::BAD_GATEWAY,
            format!("{repo} is offline: its upstream is not asked, and this is not kept here"),
        );
    }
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

/// Forgets all proxy `repo` keeps, its upstream changed (its generation
/// raised): the coordinator stops its fetches of the upstream it left
/// (their clients' answers cut, nothing of them kept) and starts none
/// again, and its rows go; how many there were.
pub(crate) fn forget_all(app: &App, repo: &str) -> Result<usize> {
    let r = app.engine.repo(repo)?;
    app.fetch.abort_repo(r.id, app.engine.upstream_gen(r.id)?);
    app.upstreams.forget(r.id);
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
    let row = pkgpod_proto::client::spawn_blocking(move || app2.engine.cache_row(id, &path))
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

/// What proxy `r` asks the coordinator for `a` by `key` (its GET, or the
/// HEAD of a file not kept), what it keeps there being `have`: at most
/// as large as its format's rules say ([`limit`]).
fn want_of(
    r: &RepoInfo,
    up: &Upstream,
    a: &Asked,
    key: Key,
    have: Option<CacheRow>,
) -> std::result::Result<Want, Failed> {
    let from = from_of(up, a)?;
    let mut want = Want::new(key, a.kind, fetch::From::Url(from), limit(r, a));
    want.renewable = file_server(&r.format);
    want.ttl = up.ttl;
    want.have = have;
    // What to ask the upstream for a document in, as the format's
    // rules say (pypi's JSON).
    want.accept = rules(&r.format).and_then(|x| x.accept(a));
    want.expect = a.expect.clone();
    // A file server's directory without its slash is moved, for the
    // client to follow.
    want.moves = file_server(&r.format) && a.kind == CacheKind::Meta;
    want.name = a.name.clone();
    want.version = a.version.clone();
    Ok(want)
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
    let key = Key::get(r.id, up.generation, a.path.clone());
    let mut want = want_of(r, up, a, key, kept_row(app, r, &a.path).await?)?;
    want.fallbacks = super::fallback::of(app, r, up.generation, &up.fallbacks, a);
    match ask(
        app,
        Some(&r.name),
        want,
        crate::fetch::Ends::Stored,
        up.offline,
    )
    .await
    {
        Answer::Fresh(row) | Answer::Stale(row) => Ok(Got::Row(Box::new(row))),
        Answer::Stream(f) => Ok(Got::Row(Box::new(whole(a, f).await?))),
        Answer::Missing => Ok(Got::Missing),
        Answer::Moved(to) => Ok(Got::Moved(to)),
        Answer::Failed(f) => Err(f.into()),
    }
}

/// A file the coordinator fetches for `a`, followed to its end: its
/// row, as it is served from the store (its bytes are there once its
/// follower, of [`crate::fetch::Ends::Stored`], ends cleanly, kept or
/// not: a later fetch's row kept first, or its upstream changed
/// meanwhile, as it was asked of the old one).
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
    if up.excluded(&name) || published_here(app, &m.repo, None, &name).await.is_some() {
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

/// What a proxy keeps of a package, asked of no upstream (a group's
/// "where would it come from", [`kept_name`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kept {
    /// Its upstream had it when last asked: its metadata is kept.
    Has,
    /// Its upstream has it not, as last asked, or it is never asked
    /// for it (excluded, not included).
    Not,
    /// Nothing kept of it: its upstream is asked when someone installs
    /// it.
    Unknown,
}

/// What proxy member `m` keeps of package `name` (as a group names it),
/// read from its cache alone: the metadata [`has_name`] reads, never
/// asked of its upstream here.
pub(crate) async fn kept_name(app: &Arc<App>, m: &Served, name: &str) -> Kept {
    let own = rules(&m.repo.format);
    let (Some(path), Some(name)) = (
        own.and_then(|x| x.name_doc(name)),
        own.and_then(|x| x.proxy_name(name)),
    ) else {
        return Kept::Not;
    };
    let format = app.engine.format(&m.repo.format).ok().cloned();
    let key_of = |n: &str| format.as_ref().and_then(|f| f.name_key(n));
    let key = key_of(&name);
    if !Names::of(&m.repo, &key_of).asks(key.as_deref().unwrap_or(&name)) {
        return Kept::Not;
    }
    match kept_row(app, &m.repo, &path).await {
        Ok(Some(row)) if row.kind == CacheKind::Miss => Kept::Not,
        Ok(Some(_)) => Kept::Has,
        _ => Kept::Unknown,
    }
}

/// The host proxy `r` fetches from, as its upstream setting names it
/// (with its port where that is not its scheme's): what its pages say
/// to those who may see it ([`crate::serving::sees_upstream`]).
pub(crate) fn upstream_host(r: &RepoInfo) -> String {
    let at = match Address::parse(
        r.setting_str("upstream"),
        Use::ProxyUpstream { format: &r.format },
    ) {
        Ok(Address::Http(a)) => a,
        Ok(Address::Registry(a)) => a.root().clone(),
        _ => return String::new(),
    };
    let usual = if at.secure() { 443 } else { 80 };
    match at.port() {
        p if p == usual => at.host().to_string(),
        p => format!("{}:{p}", at.host()),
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
    // A name a hosted repository of its format publishes: not fetched.
    if let Some(by) = published_here(&app, &r, Some(&at.caller), &a.name).await {
        let mut no = lost();
        no.headers_mut().insert(
            crate::serving::withheld::WHY,
            crate::serving::withheld::header_of(&by),
        );
        return no;
    }
    // A file of a version quarantined here: refused, its upstream not
    // asked; so too one kept as metadata where it is of a version (a
    // Maven SNAPSHOT's, which later builds replace).
    if !a.version.is_empty()
        && let Some(no) = withheld_item(&app, &r, &up, &a).await
    {
        return no;
    }
    match prepare(&app, &r, &up, &mut a).await {
        Ok(true) => {}
        Ok(false) => return lost(),
        Err(e) => return e.answer(&r.name),
    }
    // A file of a version its cooldown holds back (its document read,
    // where it has one, so it is known when it was published): refused
    // until it opens.
    if a.kind == CacheKind::File && !a.version.is_empty() {
        see_name(&app, &r, &up, &a).await;
    }
    if a.kind == CacheKind::File && !a.version.is_empty() {
        match file_opens(&app, &r, &a).await {
            Ok(None) => {}
            Ok(Some(why)) => {
                return crate::serving::withheld::refuse_in(&r, StatusCode::FORBIDDEN, &why);
            }
            Err(no) => return no.answer(&r),
        }
    }
    if let Some(own) = own {
        // A checksum of a document versions are left out of: of the
        // document as answered (its .asc, a signature of the upstream's
        // whole one, none then).
        if let Some(doc) = signed_doc(own, &a) {
            match left_out(&app, &r, &doc).await {
                Ok(hidden) if hidden.is_empty() => {}
                Ok(_) => return lost(),
                Err(no) => return no.answer(&r),
            }
        }
        if let Some(mut doc) = own.sum_of(&a) {
            let hidden = match left_out(&app, &r, &doc).await {
                Ok(hidden) => hidden,
                Err(no) => return no.answer(&r),
            };
            if !hidden.is_empty() {
                let asked = (req.headers().clone(), method == Method::HEAD);
                return summed(&app, &r, &up, own, &a, &mut doc, &hidden, asked).await;
            }
        }
    }
    let row = match get(&app, &r, &up, &a).await {
        Ok(Got::Row(row)) => row,
        Ok(Got::Missing | Got::Moved(_)) => return lost(),
        Err(e) => return e.answer(&r.name),
    };
    let Some(sha) = row.sha256 else {
        return lost();
    };
    // A file of a version, which its upstream has (a Maven SNAPSHOT's
    // too, kept as a document): the package is seen there, its document
    // read or not.
    if !a.version.is_empty() {
        crate::serving::cooldown::saw_pinned(&app, &r, &a.name).await;
    }
    // Redacted here: refused.
    if let Some(no) = crate::serving::withheld::refusal_of(&app, &r, "", Some(sha), None).await {
        return no;
    }
    // The versions its answer leaves out: hidden or quarantined here,
    // or held back by its cooldown. A document the format serves as kept
    // is made where there are some.
    let hidden = match own {
        Some(own) if a.kind == CacheKind::Meta && own.leaves_out(&a) => {
            match left_out(&app, &r, &a).await {
                Ok(hidden) => hidden,
                Err(no) => return no.answer(&r),
            }
        }
        _ => Default::default(),
    };
    if let Some(own) = own
        && (own.makes(&a) || (!hidden.is_empty() && own.leaves_out(&a)))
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
            hidden: &hidden,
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

/// Why proxy `r` does not fetch package `name`, where a hosted
/// repository of its format publishes it and protects its names
/// ([`pkgpod_engine::Engine::published_here`]), unless `r`'s `include`
/// names it exactly: "published here by <repo>", the first such
/// repository `caller` may read, with how that one lets go of a name it
/// has no version of left; else "published here".
pub(crate) async fn published_here(
    app: &Arc<App>,
    r: &RepoInfo,
    caller: Option<&crate::auth::Caller>,
    name: &str,
) -> Option<String> {
    let (app, r, name, caller) = (app.clone(), r.clone(), name.to_string(), caller.cloned());
    pkgpod_proto::client::spawn_blocking(move || {
        let key = crate::serving::cooldown::key_of(&app, &r, &name);
        let f = app.engine.format(&r.format).ok();
        let canon = |n: &str| f.as_ref().and_then(|f| f.name_key(n));
        let named = r
            .setting_list("include")
            .iter()
            .filter(|p| !p.ends_with('*'))
            .any(|p| pkgpod_proto::group::canon_pattern(p, &canon) == key);
        if named {
            return None;
        }
        let by = match app.published_here(&r.format, &key) {
            Ok(by) => by,
            Err(e) => {
                tracing::error!("{}: who publishes {key} could not be read: {e}", r.name);
                return None;
            }
        };
        if by.is_empty() {
            return None;
        }
        let seen = caller.as_ref().and_then(|c| {
            by.iter().find(|h| {
                app.engine.repo(h).is_ok_and(|hr| {
                    app.auth
                        .role(c, h, pkgpod_proto::Visibility::of(&hr))
                        .is_some()
                })
            })
        });
        Some(match seen {
            Some(h) => format!(
                "published here by {h} (once no version {h} keeps has it: pkgpod name release {h} {name})"
            ),
            None => "published here".to_string(),
        })
    })
    .await
    .ok()
    .flatten()
}

/// The versions of the package of document `a` of proxy `r` that its
/// answer leaves out ([`crate::serving::cooldown::left_out`]).
async fn left_out(
    app: &Arc<App>,
    r: &RepoInfo,
    a: &pkgpod_proto::rules::Asked,
) -> Result<std::collections::BTreeSet<String>, crate::serving::cooldown::Closed> {
    let (app, r2, name, path) = (app.clone(), r.clone(), a.name.clone(), a.path.clone());
    pkgpod_proto::client::spawn_blocking(move || {
        crate::serving::cooldown::left_out(&app, &r2, &name, &path)
    })
    .await
    .unwrap_or_else(|e| Err(crate::serving::cooldown::closed(r, "what it leaves out", e)))
}

/// Reads the document of the package of file `a` of proxy `r` first
/// where its cooldown holds the package back and it has seen none of it
/// ([`crate::serving::cooldown::unseen`]): its versions are seen then as
/// a first document's are. A maven file's is its artifact's metadata,
/// beside the directory its version is in.
async fn see_name(app: &Arc<App>, r: &RepoInfo, up: &Upstream, a: &pkgpod_proto::rules::Asked) {
    let days = r.settings.get("cooldown_days").and_then(Value::as_i64);
    if days.unwrap_or(0) <= 0 {
        return;
    }
    let (app2, r2, name) = (app.clone(), r.clone(), a.name.clone());
    let unseen = pkgpod_proto::client::spawn_blocking(move || {
        crate::serving::cooldown::unseen(&app2, &r2, &name)
    })
    .await
    .unwrap_or(false);
    if !unseen {
        return;
    }
    let Some(path) = crate::serving::cooldown::doc_of(r, a) else {
        return;
    };
    let mut d = pkgpod_proto::rules::Asked {
        path,
        kind: CacheKind::Meta,
        name: a.name.clone(),
        version: String::new(),
        count: false,
        url: None,
        expect: None,
    };
    if matches!(prepare(app, r, up, &mut d).await, Ok(true)) {
        let _ = get(app, r, up, &d).await;
    }
}

/// Why file `a` of proxy `r` is refused, where its cooldown holds it
/// back ([`crate::serving::cooldown::file_opens`]).
async fn file_opens(
    app: &Arc<App>,
    r: &RepoInfo,
    a: &pkgpod_proto::rules::Asked,
) -> Result<Option<String>, crate::serving::cooldown::Closed> {
    let days = r.settings.get("cooldown_days").and_then(Value::as_i64);
    if days.unwrap_or(0) <= 0 {
        return Ok(None);
    }
    let (app, r2, a) = (app.clone(), r.clone(), a.clone());
    pkgpod_proto::client::spawn_blocking(move || {
        crate::serving::cooldown::file_opens(&app, &r2, &a)
    })
    .await
    .unwrap_or_else(|e| Err(crate::serving::cooldown::closed(r, "its cooldown", e)))
}

/// The document whose signature `a` is (a `.asc` beside a document
/// whose checksums are of it as answered, [`ProxyRules::sum_of`]): no
/// signature of it as answered with versions left out can be made.
fn signed_doc(
    own: &dyn ProxyRules,
    a: &pkgpod_proto::rules::Asked,
) -> Option<pkgpod_proto::rules::Asked> {
    let bare = a.path.strip_suffix(".asc")?;
    let sha1 = pkgpod_proto::rules::Asked {
        path: format!("{bare}.sha1"),
        ..a.clone()
    };
    own.sum_of(&sha1)
}

/// Checksum `a` of document `doc` of proxy `r`, the versions `hidden`
/// left out of it: of the document as answered ([`ProxyRules::sum`]).
#[allow(clippy::too_many_arguments)]
async fn summed(
    app: &Arc<App>,
    r: &RepoInfo,
    up: &Upstream,
    own: &dyn ProxyRules,
    a: &pkgpod_proto::rules::Asked,
    doc: &mut pkgpod_proto::rules::Asked,
    hidden: &std::collections::BTreeSet<String>,
    (headers, head): (HeaderMap, bool),
) -> Response {
    let lost = || crate::serving::not_found_in(app, r);
    match prepare(app, r, up, doc).await {
        Ok(true) => {}
        Ok(false) => return lost(),
        Err(e) => return e.answer(&r.name),
    }
    let row = match get(app, r, up, doc).await {
        Ok(Got::Row(row)) => row,
        Ok(Got::Missing | Got::Moved(_)) => return lost(),
        Err(e) => return e.answer(&r.name),
    };
    let Some(sha) = row.sha256 else {
        return lost();
    };
    let bytes = tokio::fs::read(r.store().path(&sha))
        .await
        .unwrap_or_default();
    match own.sum(a, &bytes, hidden) {
        Some(text) => {
            pkgpod_proto::reply::document(&headers, head, "text/plain", text.into_bytes())
                .map(Body::new)
        }
        None => upstream_failed(
            &r.name,
            Failure::Unusable,
            "the upstream's document a checksum is of cannot be read",
        ),
    }
}

/// The refusal of file `a` of proxy `r` (its version, of its package
/// in its format's key: how a proxy's states name them) where that
/// version is quarantined here.
async fn withheld_item(app: &Arc<App>, r: &RepoInfo, up: &Upstream, a: &Asked) -> Option<Response> {
    let key = up.key(&a.name);
    let (app, r, version) = (app.clone(), r.clone(), a.version.clone());
    pkgpod_proto::client::spawn_blocking(move || {
        crate::serving::withheld::refusal(&app, &r, "", None, None, Some((&key, &version)))
    })
    .await
    .ok()
    .flatten()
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
        let _ = pkgpod_proto::client::spawn_blocking(move || app2.engine.cache_used(&name, &path))
            .await;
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
        if published_here(app, r, None, &a.name).await.is_some() {
            out.push(json!({"path": p, "state": "published here"}));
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
/// it; a file is what the fetch coordinator answers. From the cache when
/// it is there and fresh, or the upstream says it has not changed, or
/// does not answer in time; else streamed to the client as it arrives
/// while it is kept, by the one fetch that every client asking for it
/// meanwhile follows and that one leaving does not end, so a large
/// image does not keep the client waiting until it is all here. A HEAD
/// of a file not kept asks the upstream's HEAD alone, unless the proxy
/// redacts a file: then it is answered as its GET is (the file fetched,
/// kept and checked), so one redacted is refused, never told of.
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
    let have = match kept_row(&app, &r, &a.path).await {
        Ok(h) => h,
        Err(e) => return e.answer(&r.name),
    };
    // A HEAD of a file not kept: what the upstream's HEAD says of it,
    // nothing fetched, nothing kept; but where the proxy redacts a file,
    // what its GET would say (a redacted file evicted is refused, 410).
    // A kept file's is answered as its GET is, from what is kept.
    let kept = have.as_ref().is_some_and(|h| h.kind == CacheKind::File);
    let head_only = head && !kept && !crate::serving::withheld::redacts_any(&app, &r).await;
    let key = match head_only {
        true => Key::head(r.id, up.generation, a.path.clone()),
        false => Key::get(r.id, up.generation, a.path.clone()),
    };
    let want = match want_of(&r, &up, &a, key, have) {
        Ok(w) => w,
        Err(e) => return e.answer(&r.name),
    };
    match ask(
        &app,
        Some(&r.name),
        want,
        crate::fetch::Ends::Stored,
        up.offline,
    )
    .await
    {
        Answer::Fresh(row) | Answer::Stale(row) => files_kept(&app, &r, &a, row, req).await,
        Answer::Stream(f) if head_only => files_head(&f),
        // A kept file's HEAD, changed upstream, or one not kept where the
        // proxy redacts a file: answered once it is kept (and checked).
        Answer::Stream(f) if head => match whole(&a, f).await {
            Ok(row) => files_kept(&app, &r, &a, row, req).await,
            Err(e) => e.answer(&r.name),
        },
        // Where the repository redacts any file, taken whole and checked
        // before it is answered: one redacted, evicted or changed since
        // and fetched again, is never streamed.
        Answer::Stream(f) => match crate::serving::withheld::redacts_any(&app, &r).await {
            true => match whole(&a, f).await {
                Ok(row) => files_kept(&app, &r, &a, row, req).await,
                Err(e) => e.answer(&r.name),
            },
            false => files_streamed(&app, &r, &up.base, &a, f, req).await,
        },
        Answer::Missing | Answer::Moved(_) => status(StatusCode::NOT_FOUND),
        Answer::Failed(f) => Failed::from(f).answer(&r.name),
    }
}

/// The answer to a HEAD of a file not kept: the headers its GET,
/// streamed through, then has, as the upstream's HEAD said them (`f`).
/// Its length as the upstream's Content-Length says it (the answer to a
/// HEAD has no body to measure), or none, as that GET then says none: a
/// body of no known size, never sent to a HEAD, where an empty one would
/// say 0.
fn files_head(f: &Follower) -> Response {
    let none = futures_util::stream::empty::<std::io::Result<axum::body::Bytes>>();
    let mut out = Response::new(Body::from_stream(none));
    streamed_headers(out.headers_mut(), f.len, &f.content_type, &f.last_modified);
    out
}

/// Serves what the cache keeps for `a`, `row`.
async fn files_kept(
    app: &Arc<App>,
    r: &RepoInfo,
    a: &Asked,
    row: CacheRow,
    req: Request,
) -> Response {
    let Some(sha) = row.sha256 else {
        return status(StatusCode::NOT_FOUND);
    };
    // Redacted here: refused.
    if let Some(no) = crate::serving::withheld::refusal_of(app, r, "", Some(sha), None).await {
        return no;
    }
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

/// A file the coordinator fetches for `a` from `upstream` (proxy `r`'s),
/// served as it arrives (`f`): whole, or the one part `req` asks for
/// (unless its If-Range asks for the whole file), once its bytes are
/// in; counted as a download. A part it cannot answer so (several, one
/// past its end, of a length not said) is answered once the file is
/// kept. A fetch that breaks off cuts the answer before its end; every
/// end before its end is logged ([`fetch::Watched`], [`answer_cut`]).
async fn files_streamed(
    app: &Arc<App>,
    r: &RepoInfo,
    upstream: &str,
    a: &Asked,
    f: Follower,
    req: Request,
) -> Response {
    let hs = req.headers();
    let part = if hs.contains_key(header::RANGE) && !hs.contains_key(header::IF_RANGE) {
        match f.len.and_then(|len| Some((one_range(hs, len)?, len))) {
            Some(p) => Some(p),
            None => {
                return match whole(a, f).await {
                    Ok(row) => files_kept(app, r, a, row, req).await,
                    Err(e) => e.answer(&r.name),
                };
            }
        }
    } else {
        None
    };
    let counts = crate::serving::stats::counts(req.method(), req.headers());
    let (ct, lm) = (f.content_type.clone(), f.last_modified.clone());
    let path = &a.path;
    let (body, length, what) = match part {
        Some(((start, end), _)) => (
            f.range(start, Some(end)),
            Some(end - start + 1),
            format!("GET {path} (bytes {start}-{end}) from {upstream}"),
        ),
        None => {
            let len = f.len;
            (f.body(), len, format!("GET {path} from {upstream}"))
        }
    };
    let repo = r.name.clone();
    let tell = move |line: &str, left: bool| answer_cut(&repo, line, left);
    let body = fetch::Watched::new(body, what, length, tell);
    let mut out = Response::new(Body::from_stream(body));
    streamed_headers(out.headers_mut(), length, &ct, &lm);
    if let Some(((start, end), len)) = part {
        *out.status_mut() = StatusCode::PARTIAL_CONTENT;
        if let Ok(v) = HeaderValue::from_str(&format!("bytes {start}-{end}/{len}")) {
            out.headers_mut().insert(header::CONTENT_RANGE, v);
        }
    }
    app.stats.named(counts, &out, r, &a.name, "");
    out
}

/// The one range of bytes headers `hs` ask of a file of `len` bytes
/// (its first and last, inclusive), where they ask one within it: not
/// several, nor one past its end.
fn one_range(hs: &HeaderMap, len: u64) -> Option<(u64, u64)> {
    let spec = hs.get(header::RANGE)?.to_str().ok()?.trim();
    let spec = spec.strip_prefix("bytes=")?.trim();
    if spec.contains(',') {
        return None;
    }
    let (from, to) = spec.split_once('-')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let last = len.checked_sub(1)?;
    let (start, end) = match (from.trim(), to.trim()) {
        ("", n) if digits(n) => (len.saturating_sub(n.parse::<u64>().ok()?), last),
        (s, "") if digits(s) => (s.parse().ok()?, last),
        (s, e) if digits(s) && digits(e) => (s.parse().ok()?, e.parse::<u64>().ok()?.min(last)),
        _ => return None,
    };
    (start <= end).then_some((start, end))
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
    let read = pkgpod_proto::client::spawn_blocking(move || {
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
    use std::time::Duration;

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
            hidden: &pkgpod_proto::rules::NO_VERSIONS,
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

    /// A maven SNAPSHOT's file is a document (asked for again once old)
    /// that may be as large as a file: as a release's file, its fetch
    /// has no cap on the whole, only on each wait for its next bytes,
    /// so a slow upstream's is fetched at all. Metadata and checksums,
    /// no larger than documents, are capped.
    #[test]
    fn maven_snapshot_slow_files_have_no_cap_on_the_whole() {
        let (_d, app) = app();
        let up = Upstream {
            base: "http://127.0.0.1:9/".into(),
            fallbacks: Vec::new(),
            generation: 0,
            ttl: 60,
            names: Names::default(),
            format: None,
            offline: false,
        };
        let r = proxy_repo(&app, "snap", "maven", "http://127.0.0.1:9/");
        let snap = "org/acme/up/1.0-SNAPSHOT";
        let (file, meta) = (CacheKind::File, CacheKind::Meta);
        for (path, kind, uncapped) in [
            (format!("{snap}/up-1.0-SNAPSHOT.jar"), meta, true),
            (format!("{snap}/up-1.0-20261202.120000-1.jar"), meta, true),
            (format!("{snap}/up-1.0-SNAPSHOT.jar.sha1"), meta, false),
            (format!("{snap}/maven-metadata.xml"), meta, false),
            ("org/acme/up/maven-metadata.xml".into(), meta, false),
            ("org/acme/up/1.0/up-1.0.jar".into(), file, true),
        ] {
            let rel: Vec<&str> = path.split('/').collect();
            let a = classify("maven", &v(&rel)).unwrap();
            let key = Key::get(r.id, 0, a.path.clone());
            let w = want_of(&r, &up, &a, key, None).unwrap();
            let got = (w.kind, crate::fetch::uncapped(&w));
            assert_eq!(got, (kind, uncapped), "{path}");
        }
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
        let up = Upstream {
            base: "http://127.0.0.1:9/".into(),
            fallbacks: Vec::new(),
            generation: 0,
            ttl: 60,
            names: Names::default(),
            format: None,
            offline: false,
        };
        let asked = |kind| Asked {
            path: "a".into(),
            kind,
            name: "a".into(),
            version: String::new(),
            count: false,
            url: None,
            expect: None,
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
            for kind in [CacheKind::File, CacheKind::Meta] {
                let key = Key::get(r.id, 0, "a");
                let w = want_of(&r, &up, &asked(kind), key, None).unwrap();
                assert_eq!(w.renewable, files, "{format}");
                assert_eq!((w.kind, w.ttl), (kind, 60), "{format}");
                assert_eq!(w.moves, files && kind == CacheKind::Meta, "{format}");
            }
        }
        let refused = check_settings("files", None, &[]).unwrap_err();
        assert_eq!(
            refused.to_string(),
            "a files proxy needs upstream: the file server's base URL (https://…/)"
        );
        let up = |format| {
            let u = pkgpod_base::addr::Use::ProxyUpstream { format };
            Address::parse("http://127.0.0.1:9/", u).unwrap()
        };
        assert!(check_settings("files", Some(&up("files")), &[]).is_ok());
        for f in ["npm", "pypi", "cargo", "go", "maven"] {
            assert!(check_settings(f, None, &[]).is_ok(), "{f}");
            assert!(check_settings(f, Some(&up(f)), &[]).is_ok(), "{f}");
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
            fallbacks: Vec::new(),
            generation: 0,
            ttl: 0,
            names: Names {
                include: Vec::new(),
                exclude: v(&["example.com/internal/*", "corp.example/x"]),
            },
            format: None,
            offline: false,
        };
        assert!(up.excluded("example.com/internal/tool") && up.excluded("corp.example/x"));
        assert!(!up.excluded("corp.example/xy") && !up.excluded("example.com/greet"));
    }

    /// A proxy with an include list asks its upstream only for the
    /// names it matches, and never one its exclude list matches, each
    /// read in its format's key of a name: pip asks for a project by
    /// any spelling of it, as a group does.
    #[test]
    fn choose_a_proxy_asks_what_include_takes_and_exclude_leaves() {
        let (_d, app) = app();
        proxy_repo(&app, "pyup", "pypi", "http://127.0.0.1:9/simple/");
        let set = json!({"include": "Acme_*", "exclude": "acme-secret"});
        let r = app.engine.update_settings("pyup", &set).unwrap();
        let format = app.engine.format("pypi").ok().cloned();
        let names = Names::of(&r, &|n| format.as_ref().and_then(|f| f.name_key(n)));
        assert_eq!(names.include, ["acme-*"]);
        let up = Upstream {
            base: String::new(),
            fallbacks: Vec::new(),
            generation: 0,
            ttl: 0,
            names,
            format,
            offline: false,
        };
        for (name, asked) in [
            ("acme-tools", true),
            ("Acme.Tools", true),
            ("acme_secret", false),
            ("ACME-Secret", false),
            ("acmetools", false),
            ("hello", false),
        ] {
            assert_eq!(!up.excluded(name), asked, "{name}");
        }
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
    #[derive(Clone)]
    pub(crate) struct Warned(pub(crate) Arc<Mutex<Vec<String>>>);

    /// A new [`Warned`] keeps a subscriber registered for good, one that
    /// takes every event. Without it, while a test's own is the only
    /// one registered, tracing asks a thread with none (another test's)
    /// about a call site that thread reaches first, keeps its "no one
    /// wants it" for every thread, and the test's warning there is lost.
    impl Default for Warned {
        fn default() -> Warned {
            static KEPT: OnceLock<tracing::Dispatch> = OnceLock::new();
            KEPT.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
            Warned(Arc::default())
        }
    }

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

    /// The server's log lines of every level, as [`Warned`] keeps its
    /// warnings: each line's level and words.
    #[derive(Clone, Default)]
    pub(crate) struct Logged(Arc<Mutex<Vec<(tracing::Level, String)>>>);

    impl Logged {
        /// Keeps the lines logged on this thread while the guard lives.
        pub(crate) fn on(&self) -> tracing::subscriber::DefaultGuard {
            use tracing_subscriber::layer::SubscriberExt;
            // Its subscriber kept for good, as Warned's is.
            let _ = Warned::default();
            tracing::subscriber::set_default(tracing_subscriber::registry().with(self.clone()))
        }

        /// The lines that start with `prefix`.
        pub(crate) fn of(&self, prefix: &str) -> Vec<(tracing::Level, String)> {
            let all = self.0.lock().unwrap();
            all.iter()
                .filter(|l| l.1.starts_with(prefix))
                .cloned()
                .collect()
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Logged {
        fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
            struct Message(String);
            impl tracing::field::Visit for Message {
                fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                    if f.name() == "message" {
                        self.0 = format!("{v:?}");
                    }
                }
            }
            let mut m = Message(String::new());
            e.record(&mut m);
            self.0.lock().unwrap().push((*e.metadata().level(), m.0));
        }
    }

    /// A warning logged on the thread of a [`Warned`] is seen even when
    /// another thread, with no subscriber, reached its call site first.
    #[test]
    fn proxy_warned_sees_a_call_site_another_thread_reached_first() {
        use tracing_subscriber::layer::SubscriberExt;
        let w = Warned::default();
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(w.clone()));
        let warn = || tracing::warn!("hello");
        std::thread::spawn(warn).join().unwrap();
        warn();
        assert_eq!(*w.0.lock().unwrap(), ["hello"]);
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
    /// read on to its end, and its fetch ends: the coordinator holds no
    /// flight of it.
    #[tokio::test(flavor = "multi_thread")]
    async fn files_fetch_late_files_that_cannot_be_kept_are_not_read() {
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
            while app.fetch.census().flights > 0 {
                assert!(
                    t.elapsed() < Duration::from_secs(20),
                    "{name}: its fetch goes on"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(app.engine.cache_get(name, "f.txt").unwrap().unwrap().etag == "\"o\"");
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

    /// A files proxy's upstream changed while a file is fetched from the
    /// old one: forgetting what it kept stops that fetch, so its client's
    /// answer is cut (not ended cleanly on the old file), nothing of it is
    /// kept, no flight is left; the next request asks the new upstream.
    #[tokio::test(flavor = "multi_thread")]
    async fn files_fetch_a_new_upstream_stops_the_old_one_s_fetches() {
        use std::io::Write;
        use tower::ServiceExt;
        let (_d, app) = app();
        let old = stub(|_, _, c| {
            let _ = c.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello",
            );
            std::thread::sleep(Duration::from_secs(30));
        });
        let new = stub(|_, _, c| reply(c, "200 OK", b"acme"));
        proxy_repo(&app, "fnew", "files", &old);
        let req = axum::http::Request::builder()
            .uri("/fnew/f.bin")
            .header(header::HOST, "localhost")
            .body(Body::empty())
            .unwrap();
        let resp = crate::serving::router(app.clone())
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let reading = tokio::spawn(axum::body::to_bytes(resp.into_body(), usize::MAX));
        let trust = pkgpod_engine::Trust::Admin;
        app.engine
            .update_settings_as("fnew", &json!({"upstream": new}), trust)
            .unwrap();
        forget_all(&app, "fnew").unwrap();
        let cut = tokio::time::timeout(Duration::from_secs(5), reading)
            .await
            .expect("still reading the old upstream's file")
            .unwrap();
        assert!(cut.is_err(), "ended cleanly: {cut:?}");
        assert_eq!(app.fetch.census().flights, 0);
        assert!(app.engine.cache_get("fnew", "f.bin").unwrap().is_none());
        assert_eq!(get(&app, "/fnew/f.bin").await, (200, b"acme".to_vec()));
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
        let shown = app.auth.audit_for(again.id, 50).unwrap();
        assert!(
            shown.iter().all(|r| r["action"] != "cache prefetch"),
            "the deleted p's prefetch is in the new p's Activity: {shown:?}"
        );
    }

    /// What a client of the server reads of GET `path` (of `range`, if
    /// given): the status, the length the answer says, the bytes it had,
    /// and whether the body ended in an error. `headed` is called once
    /// the answer's head is here, before its body is read.
    async fn read_cut(
        app: &Arc<App>,
        path: &str,
        range: Option<&str>,
        headed: impl FnOnce(),
    ) -> (u16, Option<String>, Vec<u8>, bool) {
        use futures_util::StreamExt;
        use tower::ServiceExt;
        let mut req = axum::http::Request::builder()
            .uri(path)
            .header(header::HOST, "localhost");
        if let Some(r) = range {
            req = req.header(header::RANGE, r);
        }
        let resp = crate::serving::router(app.clone())
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let st = resp.status().as_u16();
        let len = resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .map(|v| v.to_str().unwrap().to_string());
        headed();
        let mut body = resp.into_body().into_data_stream();
        let mut got = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(30), async {
            while let Some(c) = body.next().await {
                match c {
                    Ok(c) => got.extend_from_slice(&c),
                    Err(_) => return true,
                }
            }
            false
        });
        let broke = read.await.expect("the body ends");
        (st, len, got, broke)
    }

    /// A file a files proxy sends as it comes that its upstream cuts off
    /// (the connection closed short of the length it said) cuts its
    /// client's answer off, and the server's log says so each time, of
    /// a range too: the proxy, what was asked of which upstream, how far
    /// it came, and why. Nothing is kept, and the fetch has left the
    /// flight table by the time its client is cut off.
    ///
    /// The upstream cuts each answer off once its client has the head:
    /// a client that looks only after the fetch failed is answered 502
    /// (the fetch's failure), not the upstream's head.
    #[tokio::test(flavor = "multi_thread")]
    async fn files_fetch_a_file_its_upstream_cuts_off_is_logged_each_time() {
        use std::io::Write;
        let log = Logged::default();
        let _on = log.on();
        let (_d, app) = app();
        let body: Vec<u8> = (0..(256u32 << 10)).map(|i| (i % 251) as u8).collect();
        let n = body.len();
        let (cut, wait) = std::sync::mpsc::channel::<()>();
        let wait = Mutex::new(wait);
        let up = stub(move |_, _, c| {
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n"
            );
            let _ = c.write_all(&body[..n / 2]);
            let _ = c.flush();
            let _ = wait.lock().unwrap().recv_timeout(Duration::from_secs(20));
        });
        proxy_repo(&app, "fcut", "files", &up);
        let headed = || cut.send(()).unwrap();
        let (st, len, got, broke) = read_cut(&app, "/fcut/a.bin", None, headed).await;
        assert_eq!((st, len), (200, Some(n.to_string())));
        assert!(
            broke && got.len() <= n / 2,
            "{} bytes, cut: {broke}",
            got.len()
        );
        // Out of the table before its end is told: the next request
        // starts its own fetch.
        assert_eq!(app.fetch.census().flights, 0);
        let (first, last) = (n - 100, n - 1);
        let range = format!("bytes={first}-{last}");
        let (st, _, part, broke) = read_cut(&app, "/fcut/a.bin", Some(&range), headed).await;
        assert_eq!((st, part.len(), broke), (206, 0, true));
        let want = [
            format!(
                "fcut: GET a.bin from {up}: the answer ended after {} of {n} bytes: {up}a.bin: ",
                got.len()
            ),
            format!(
                "fcut: GET a.bin (bytes {first}-{last}) from {up}: the answer ended after 0 of 100 bytes: {up}a.bin: "
            ),
        ];
        let lines = log.of("fcut: ");
        assert_eq!(lines.len(), 2, "{lines:?}");
        for ((level, line), want) in lines.iter().zip(&want) {
            assert_eq!(*level, tracing::Level::WARN);
            assert!(line.starts_with(want.as_str()), "{line}\nnot {want}");
        }
        assert!(app.engine.cache_get("fcut", "a.bin").unwrap().is_none());
    }

    /// A client that leaves a file a files proxy sends as it comes is
    /// logged as info (its doing, or of a proxy between it and the
    /// server), with how far it came, once a minute for each proxy; the
    /// fetch goes on, and the file is kept.
    #[tokio::test(flavor = "multi_thread")]
    async fn files_fetch_a_client_that_leaves_a_file_is_logged_once_a_minute() {
        use futures_util::StreamExt;
        use std::io::Write;
        use tower::ServiceExt;
        let log = Logged::default();
        let _on = log.on();
        let (_d, app) = app();
        let body: Vec<u8> = (0..(1u32 << 20)).map(|i| (i % 251) as u8).collect();
        let n = body.len();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let wait = Mutex::new(wait);
        let up = stub(move |_, _, c| {
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n"
            );
            let _ = c.write_all(&body[..n / 2]);
            let _ = c.flush();
            let _ = wait.lock().unwrap().recv_timeout(Duration::from_secs(20));
            let _ = c.write_all(&body[n / 2..]);
        });
        proxy_repo(&app, "fleft", "files", &up);
        // Two clients leave, one after the other.
        let mut left = Vec::new();
        for _ in 0..2 {
            let req = axum::http::Request::builder()
                .uri("/fleft/a.bin")
                .header(header::HOST, "localhost")
                .body(Body::empty())
                .unwrap();
            let resp = crate::serving::router(app.clone())
                .oneshot(req)
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let mut b = resp.into_body().into_data_stream();
            let mut got = 0;
            while got < n / 4 {
                let c = tokio::time::timeout(Duration::from_secs(10), b.next())
                    .await
                    .expect("the first half")
                    .unwrap()
                    .unwrap();
                got += c.len();
            }
            drop(b);
            left.push(got);
        }
        let want = format!(
            "fleft: GET a.bin from {up}: the client left after {} of {n} bytes",
            left[0]
        );
        assert_eq!(log.of("fleft: "), [(tracing::Level::INFO, want)]);
        go.send(()).unwrap();
        let t = std::time::Instant::now();
        while app.engine.cache_get("fleft", "a.bin").unwrap().is_none() {
            assert!(t.elapsed() < Duration::from_secs(20), "not kept");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(log.of("fleft: ").len(), 1);
    }

    /// An upstream that refuses the connection is told as failing, with
    /// its cause in plain words and the request kept; offline, it is
    /// never asked, and a name not kept fails in its own words.
    #[tokio::test]
    async fn upstream_health_and_offline() {
        use crate::serving::health::{Cause, Outcome};
        let (_d, app) = app();
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let r = proxy_repo(&app, "down", "pypi", &format!("http://127.0.0.1:{port}/"));
        let m = app.served("down").unwrap();
        assert!(matches!(has_name(&app, &m, "hello").await, Has::Failed(_)));
        let st = app.upstreams.state(r.id);
        assert!(st.failing_since.is_some());
        assert_eq!((st.failures, st.total), (1, 1));
        assert_eq!(st.cause, Some(Cause::Refused));
        let asked = app.upstreams.requests(r.id);
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].path, "simple/hello/");
        assert_eq!(
            asked[0].outcome,
            Outcome::Failed {
                cause: Cause::Refused,
                status: 502
            }
        );
        // What is kept answers what it asks no upstream for.
        assert_eq!(kept_name(&app, &m, "hello").await, Kept::Unknown);
        app.engine
            .update_settings("down", &json!({"offline": true}))
            .unwrap();
        let m = app.served("down").unwrap();
        match has_name(&app, &m, "hello").await {
            Has::Failed(why) => assert!(why.contains(OFFLINE), "{why}"),
            _ => panic!("not failed"),
        }
        let st = app.upstreams.state(r.id);
        assert_eq!((st.failures, st.total), (1, 1), "offline is no failure");
        assert_eq!(
            app.upstreams.requests(r.id)[0].outcome,
            Outcome::Offline { status: 502 }
        );
        let resp = upstream_failed("down", Failure::Nowhere, OFFLINE);
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        // Its upstream changed: nothing known of the new one.
        forget_all(&app, "down").unwrap();
        assert_eq!(app.upstreams.state(r.id).failing_since, None);
    }
}
