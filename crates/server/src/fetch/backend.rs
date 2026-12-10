// SPDX-License-Identifier: AGPL-3.0-only

//! The coordinator's backend in the server: proxies' rows in the
//! engine, their files in their stores, and their upstreams asked
//! through the Egress.
//!
//! A proxy's URLs are asked through an Egress client held to the reach
//! of who set its upstream and fallbacks (`addr_trusted`): internal
//! addresses for their own hosts only where a server admin set them;
//! every other host, one its documents or redirects name, at public
//! reach (and what `upstream_allow` lists). One is kept for each proxy
//! and generation of its upstream, made again when the server's egress
//! settings or the trust change, and asks nothing once the upstream
//! changed. The proxy's upstream secret for an origin goes to that
//! origin only where it is its upstream's or a fallback's: not to
//! another host a document names, and a redirect to another origin
//! drops it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use futures_util::{StreamExt, TryStreamExt};
use http::{HeaderValue, header};
use pkgpod_base::addr::{Address, HttpAddr, Use};
use pkgpod_base::store::Store;
use pkgpod_engine::cache::{CacheKind, CacheRow, Commit};
use pkgpod_net::{Client, Egress, Options, Reach, Scope};
use pkgpod_proto::Failed;
use pkgpod_proto::fetch::{Fault, UpError, UpRequest, UpResponse, Upstream};
use pkgpod_proto::rules::BoxFuture;
use rusqlite::OptionalExtension;

use super::{Backend, Coordinator, Kept, SystemClock};
use crate::App;
use crate::auth::seal::Secret;

/// How long a connection to an upstream may take to open, and a read
/// may wait for more of its answer.
const CONNECT: Duration = Duration::from_secs(10);
const READ: Duration = Duration::from_secs(60);

impl Coordinator {
    /// The server's coordinator: it keeps what proxies of `app` fetch,
    /// its seqs after `last`, the latest of the rows kept.
    pub(crate) fn wired(app: Weak<App>, last: i64) -> Coordinator {
        let backend = Wired {
            app,
            names: Mutex::new(HashMap::new()),
        };
        Coordinator::build(Arc::new(backend), Arc::new(SystemClock), last)
    }
}

/// A proxy's upstream as it is now.
pub(crate) struct Now {
    pub(crate) name: String,
    /// Its upstream generation.
    pub(crate) generation: i64,
    /// Its upstream (an OCI proxy's registry's root): none where it is
    /// not an address a proxy asks.
    pub(crate) upstream: Option<HttpAddr>,
    /// Its fallbacks (an OCI proxy's registries' roots), in order.
    pub(crate) fallbacks: Vec<HttpAddr>,
    /// A server admin set them last: their hosts may be internal.
    pub(crate) trusted: bool,
}

impl Now {
    /// What a fetch of `addr` is held to: the host of its upstream, or of
    /// the fallback whose host it is, at the reach of who set them, and
    /// every other host at public reach.
    fn scope(&self, upstream: &HttpAddr, addr: &HttpAddr) -> Scope {
        let reach = if self.trusted {
            Reach::Internal
        } else {
            Reach::Public
        };
        let own = self
            .fallbacks
            .iter()
            .find(|f| f.host() == addr.host() && upstream.host() != addr.host())
            .unwrap_or(upstream);
        Scope::of(own.host(), reach)
    }

    /// Whether `addr`'s origin is its upstream's or a fallback's: where
    /// its secret for that origin goes.
    fn owns(&self, addr: &HttpAddr) -> bool {
        let o = addr.origin();
        self.upstream
            .iter()
            .chain(&self.fallbacks)
            .any(|a| a.origin() == o)
    }
}

/// An address setting's text, parsed for a proxy of `format`: an
/// address to ask (an OCI proxy's registry's root), or none.
fn asked_at(text: &str, format: &str) -> Option<HttpAddr> {
    match Address::parse(text, Use::ProxyUpstream { format }) {
        Ok(Address::Http(a)) => Some(a),
        Ok(Address::Registry(r)) => Some(r.root().clone()),
        _ => None,
    }
}

/// Proxy `repo`'s upstream as it is now, read in one go with its
/// generation and trust (none where there is no such repository).
pub(crate) fn upstream_now(app: &App, repo: i64) -> crate::Result<Option<Now>> {
    let row: Option<(String, String, i64, bool, String)> = app.db.read(|c| {
        c.query_row(
            "SELECT name, format, upstream_gen, addr_trusted, settings FROM repos WHERE id = ?1",
            [repo],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
    })?;
    let Some((name, format, generation, trusted, settings)) = row else {
        return Ok(None);
    };
    let settings: serde_json::Value = serde_json::from_str(&settings).unwrap_or_default();
    let upstream = asked_at(settings["upstream"].as_str().unwrap_or(""), &format);
    let fallbacks = settings["fallbacks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| asked_at(v.as_str()?, &format))
        .collect();
    Ok(Some(Now {
        name,
        generation,
        upstream,
        fallbacks,
        trusted,
    }))
}

/// The server's side of the coordinator.
struct Wired {
    app: Weak<App>,
    /// Proxies' names by id, as their upstreams were last made: for the
    /// log, which may not wait for the database.
    names: Mutex<HashMap<i64, String>>,
}

/// The server's failure `e` as a fetch is told it (logged here).
fn failed(e: impl Into<crate::Error>) -> Failed {
    failed_at("a proxy's fetch", e)
}

/// The server's failure `e` at `named` (what it failed at), as a fetch
/// is told it (logged here).
fn failed_at(named: &str, e: impl Into<crate::Error>) -> Failed {
    let e = e.into();
    tracing::error!("{named}: {e}");
    Failed {
        full: e.status() == http::StatusCode::INSUFFICIENT_STORAGE,
    }
}

/// What proxy `repo` keeps at `path` from its upstream now: a row kept
/// under an earlier generation of it (before its upstream changed) is
/// none. Blocks.
pub(crate) fn live_row(
    engine: &pkgpod_engine::Engine,
    repo: i64,
    path: &str,
) -> Result<Option<CacheRow>, Failed> {
    engine.cache_row(repo, path).map_err(failed)
}

impl Wired {
    fn app(&self) -> Result<Arc<App>, Failed> {
        self.app.upgrade().ok_or(Failed { full: false })
    }

    /// Proxy `repo` as it is now.
    fn repo(&self, app: &App, repo: i64) -> Result<pkgpod_engine::RepoInfo, Failed> {
        let name: Option<String> = app
            .db
            .read(|c| {
                c.query_row("SELECT name FROM repos WHERE id = ?1", [repo], |r| r.get(0))
                    .optional()
            })
            .map_err(failed)?;
        let name = name.ok_or(Failed { full: false })?;
        app.engine.repo(&name).map_err(failed)
    }

    /// Proxy `repo` kept a file: its least recently used unpinned files
    /// go while its files take more than its `max_mib`, before a
    /// follower that waits for it to be stored reads the file's end (a
    /// fetch no request follows any more included; one that sends it
    /// on may have had it all, [`super::Ends::Checked`]).
    fn shrink(&self, app: &App, repo: i64) -> Result<(), Failed> {
        let r = self.repo(app, repo)?;
        let mib = r
            .settings
            .get("max_mib")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0)
            .max(0) as u64;
        if mib > 0 {
            app.engine
                .cache_shrink(&r.name, mib << 20)
                .map_err(failed)?;
        }
        Ok(())
    }
}

fn kept(c: Commit) -> Kept {
    match c {
        Commit::Kept => Kept::Kept,
        Commit::Newer => Kept::Newer,
        Commit::Stale => Kept::Changed,
    }
}

impl Backend for Wired {
    fn last_seq(&self) -> Result<i64, Failed> {
        self.app()?.engine.cache_last_seq().map_err(failed)
    }

    fn generation(&self, repo: i64) -> Result<Option<i64>, Failed> {
        match self.app()?.engine.upstream_gen(repo) {
            Ok(g) => Ok(Some(g)),
            Err(pkgpod_engine::Error::NotFound(_)) => Ok(None),
            Err(e) => Err(failed(e)),
        }
    }

    fn row(&self, repo: i64, path: &str) -> Result<Option<CacheRow>, Failed> {
        live_row(&self.app()?.engine, repo, path)
    }

    fn store(&self, repo: i64) -> Result<Store, Failed> {
        let app = self.app()?;
        Ok(self.repo(&app, repo)?.store())
    }

    fn commit(
        &self,
        repo: i64,
        generation: i64,
        seq: i64,
        rows: &[CacheRow],
    ) -> Result<Kept, Failed> {
        let Some((row, also)) = rows.split_first() else {
            return Ok(Kept::Kept);
        };
        let app = self.app()?;
        // Named in the log: a file's client may have had it whole, and
        // be told nothing of it.
        let c = app
            .engine
            .cache_commit(repo, generation, seq, row, also)
            .map_err(|e| {
                let named = format!("{}: {}: could not be kept", self.name(repo), row.path);
                failed_at(&named, e)
            })?;
        // The versions a document kept lists are seen (a cooldown
        // counts from then where the document gives no time).
        if c == Commit::Kept
            && rows.iter().any(|r| r.kind == CacheKind::Meta)
            && let Ok(r) = self.repo(&app, repo)
        {
            for row in rows {
                crate::serving::cooldown::saw(&app, &r, row);
            }
        }
        // A document kept with a file (an OCI tag with its manifest)
        // grows the proxy too.
        if c == Commit::Kept && rows.iter().any(|r| r.kind == CacheKind::File) {
            // Kept all the same: the next file kept shrinks again.
            let _ = self.shrink(&app, repo);
        }
        Ok(kept(c))
    }

    fn renew(
        &self,
        repo: i64,
        generation: i64,
        seq: i64,
        path: &str,
        validated: Option<&pkgpod_base::Digest>,
        fetched: i64,
    ) -> Result<Kept, Failed> {
        let app = self.app()?;
        let c = app
            .engine
            .cache_renew(repo, generation, seq, path, validated, fetched)
            .map_err(failed)?;
        Ok(kept(c))
    }

    fn upstream(&self, repo: i64, generation: i64) -> Result<Arc<dyn Upstream>, Fault> {
        let app = self.app().map_err(Fault::Here)?;
        if let Ok(Some(now)) = upstream_now(&app, repo) {
            let mut names = self.names.lock().unwrap_or_else(|e| e.into_inner());
            names.insert(repo, now.name);
        }
        Ok(Arc::new(ProxyUpstream {
            app: self.app.clone(),
            repo,
            generation,
            made: Arc::new(Mutex::new(Vec::new())),
        }))
    }

    fn name(&self, repo: i64) -> String {
        let names = self.names.lock().unwrap_or_else(|e| e.into_inner());
        names
            .get(&repo)
            .cloned()
            .unwrap_or_else(|| format!("proxy {repo}"))
    }
}

/// What a proxy's URLs are asked through, for one generation of its
/// upstream (see the module's words).
struct ProxyUpstream {
    app: Weak<App>,
    repo: i64,
    generation: i64,
    /// The clients made, one for each scope (its upstream's host's, a
    /// fallback's).
    made: Arc<Mutex<Vec<Made>>>,
}

/// A client made, and of what.
struct Made {
    /// The Egress's generation ([`App::egress_now`]).
    egress: u64,
    scope: Scope,
    client: Client,
}

/// The client of `scope` from `egress` (of generation `g`): the one made
/// before, where it is of both. Those of another egress go.
fn client_of(
    made: &Mutex<Vec<Made>>,
    (g, egress): (u64, Arc<Egress>),
    scope: Scope,
) -> Result<Client, UpError> {
    let mut m = made.lock().unwrap_or_else(|e| e.into_inner());
    m.retain(|x| x.egress == g);
    if let Some(x) = m.iter().find(|x| x.scope == scope) {
        return Ok(x.client.clone());
    }
    let opts = Options::new(format!("pkgpod/{}", pkgpod_base::version()))
        .connect_timeout(CONNECT)
        .read_timeout(READ);
    let client = egress
        .client(scope.clone(), &opts)
        .map_err(|e| UpError::Refused(format!("an HTTP client: {e}")))?;
    m.push(Made {
        egress: g,
        scope,
        client: client.clone(),
    });
    Ok(client)
}

/// `e` and what it says came under it, without the URL (the caller
/// names it).
pub(crate) fn words(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut s = e.to_string();
    let mut under = std::error::Error::source(&e);
    while let Some(x) = under {
        s.push_str(": ");
        s.push_str(&x.to_string());
        under = x.source();
    }
    s
}

/// An HTTP client's error as the coordinator is told it: refused where
/// the Egress refused where it went.
fn up_error(e: reqwest::Error) -> UpError {
    if let Some(r) = pkgpod_net::refused(&e) {
        return UpError::Refused(r.to_string());
    }
    if e.is_timeout() {
        return UpError::Timeout;
    }
    UpError::Unreachable(words(e))
}

impl Upstream for ProxyUpstream {
    fn send(&self, req: UpRequest) -> BoxFuture<'static, Result<UpResponse, UpError>> {
        let (app, repo, generation, made) = (
            self.app.clone(),
            self.repo,
            self.generation,
            self.made.clone(),
        );
        Box::pin(async move {
            let addr = match Address::parse(&req.url, Use::Named) {
                Ok(Address::Http(a)) => a,
                Ok(_) => return Err(UpError::Refused("not an http(s) address".into())),
                Err(e) => return Err(UpError::Refused(e.to_string())),
            };
            let app = app
                .upgrade()
                .ok_or_else(|| UpError::Refused("the server is stopping".into()))?;
            // The proxy as it is now, and its secret for the origin asked
            // where that is its upstream's or a fallback's, read off the
            // request's thread.
            let (read, at) = (app.clone(), addr.clone());
            let now = tokio::task::spawn_blocking(move || {
                let Some(now) = upstream_now(&read, repo)? else {
                    return Ok(None);
                };
                let secret = match now.generation == generation && now.owns(&at) {
                    true => read.upstream_secret(repo, &at.origin())?,
                    false => None,
                };
                Ok::<_, crate::Error>(Some((now, secret)))
            })
            .await
            .map_err(|e| UpError::Refused(format!("the server: {e}")))?
            .map_err(|e| UpError::Refused(format!("the proxy's upstream: {e}")))?;
            let changed = || UpError::Refused("the upstream changed; ask again".into());
            let Some((now, secret)) = now else {
                return Err(UpError::Refused("the proxy is gone".into()));
            };
            if now.generation != generation {
                return Err(changed());
            }
            let Some(upstream) = &now.upstream else {
                return Err(UpError::Refused(
                    "its upstream is not an address to ask".into(),
                ));
            };
            let client = client_of(&made, app.egress_now(), now.scope(upstream, &addr))?;
            let mut rb = client
                .request(req.verb.method(), &addr)
                .map_err(|e| UpError::Refused(e.to_string()))?
                .headers(req.headers);
            if let Some(s) = secret {
                rb = rb.header(header::AUTHORIZATION, authorization(&s)?);
            }
            let resp = rb.send().await.map_err(up_error)?;
            let final_url = if *resp.url() == addr.url() {
                req.url
            } else {
                resp.url().to_string()
            };
            Ok(UpResponse {
                status: resp.status(),
                headers: resp.headers().clone(),
                final_url,
                body: resp
                    .bytes_stream()
                    .map_err(|e| UpError::Cut(words(e)))
                    .boxed(),
            })
        })
    }
}

/// The `Authorization` of secret `s`, marked sensitive (never logged).
fn authorization(s: &Secret) -> Result<HeaderValue, UpError> {
    let mut v = HeaderValue::from_str(&s.authorization())
        .map_err(|_| UpError::Refused("its upstream secret is no header value".into()))?;
    v.set_sensitive(true);
    Ok(v)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, Write};

    use http::{HeaderMap, StatusCode};
    use pkgpod_engine::secrets::SecretKind;
    use pkgpod_proto::fetch::Verb;

    use super::*;
    use crate::serving::proxy::tests::{app, proxy_repo};

    /// What an [`upstream`] was sent: each request's path and its
    /// Authorization ("" where none).
    type Seen = Arc<Mutex<Vec<(String, String)>>>;

    /// A stand-in upstream that answers every request 200 "hello", and
    /// notes it ([`Seen`]).
    fn upstream() -> (String, Seen) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = format!("http://127.0.0.1:{}/", l.local_addr().unwrap().port());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let noted = seen.clone();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                let mut line = String::new();
                let _ = r.read_line(&mut line);
                let mut auth = String::new();
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).is_err() || h.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':')
                        && k.eq_ignore_ascii_case("authorization")
                    {
                        auth = v.trim().to_string();
                    }
                }
                let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                noted.lock().unwrap().push((path, auth));
                let _ = c.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                );
            }
        });
        (at, seen)
    }

    async fn ask(up: &Arc<dyn Upstream>, url: &str) -> Result<StatusCode, UpError> {
        let req = UpRequest {
            verb: Verb::Get,
            url: url.into(),
            headers: HeaderMap::new(),
        };
        up.send(req).await.map(|r| r.status)
    }

    /// What a proxy's URLs are asked through is held, at each request, to
    /// the proxy as it is: the reach of who set its upstream (a server
    /// admin's reaches its host on the loopback, a repository admin's
    /// not, but where upstream_allow lists it), and its generation (once
    /// its upstream changed, it asks nothing). One is kept per proxy and
    /// generation.
    #[tokio::test(flavor = "multi_thread")]
    async fn meta_fetch_a_proxy_s_client_follows_its_trust_egress_and_generation() {
        let (_d, app) = app();
        let (at, seen) = upstream();
        let r = proxy_repo(&app, "mf", "npm", &at);
        let up = app.fetch.upstream(r.id, 0).await.unwrap();
        let again = app.fetch.upstream(r.id, 0).await.unwrap();
        assert!(Arc::ptr_eq(&up, &again), "made again");
        let url = format!("{at}hello");
        assert_eq!(ask(&up, &url).await, Ok(StatusCode::OK));
        // Not trusted: refused, asking nothing.
        app.engine.set_addr_trusted("mf", false).unwrap();
        let e = ask(&up, &url).await.unwrap_err();
        assert!(
            matches!(&e, UpError::Refused(w) if w.contains("server admins")),
            "{e:?}"
        );
        assert_eq!(seen.lock().unwrap().len(), 1);
        // Listed in upstream_allow: asked, whoever set it.
        let allow = crate::ops::settings::UPSTREAM_ALLOW.name;
        crate::auth::keys::set_setting(&app.db, allow, Some("127.0.0.1")).unwrap();
        app.egress_changed().unwrap();
        assert_eq!(ask(&up, &url).await, Ok(StatusCode::OK));
        // Another upstream: the old generation's asks nothing.
        app.engine
            .update_settings(
                "mf",
                &serde_json::json!({"upstream": format!("{at}other/")}),
            )
            .unwrap();
        let e = ask(&up, &url).await.unwrap_err();
        assert_eq!(
            e,
            UpError::Refused("the upstream changed; ask again".into())
        );
        assert_eq!(seen.lock().unwrap().len(), 2);
        let now = app.fetch.upstream(r.id, 1).await.unwrap();
        assert!(!Arc::ptr_eq(&up, &now));
        assert_eq!(ask(&now, &url).await, Ok(StatusCode::OK));
    }

    /// A deleted proxy's fetches stop (its id may be another's later):
    /// a request that waits for one is answered, and the coordinator
    /// holds nothing of it.
    #[tokio::test(flavor = "multi_thread")]
    async fn meta_fetch_a_deleted_proxy_s_fetches_stop() {
        use pkgpod_engine::cache::CacheKind;
        use pkgpod_proto::fetch::{Answer, Key, Want};
        // An upstream that takes connections and never answers.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = format!("http://127.0.0.1:{}/", l.local_addr().unwrap().port());
        let held = Arc::new(Mutex::new(Vec::new()));
        let h = held.clone();
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                h.lock().unwrap().push(c);
            }
        });
        let (_d, app) = app();
        let r = proxy_repo(&app, "md", "npm", &at);
        let Ok(Address::Http(url)) = Address::parse(&format!("{at}hello"), Use::Named) else {
            panic!("{at}")
        };
        let want = Want::new(
            Key::get(r.id, 0, "hello"),
            CacheKind::Meta,
            pkgpod_proto::fetch::From::Url(url),
            1 << 20,
        );
        let c = app.clone();
        let asked = tokio::spawn(async move { c.fetch.lookup(want).await });
        let t = std::time::Instant::now();
        while held.lock().unwrap().is_empty() {
            assert!(t.elapsed() < Duration::from_secs(10), "not asked");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        app.delete_repo("md", "test", false).unwrap();
        let a = tokio::time::timeout(Duration::from_secs(5), asked)
            .await
            .expect("still waiting")
            .unwrap();
        assert!(matches!(a, Answer::Failed(_)), "{a:?}");
        let census = || app.fetch.census();
        while census() != super::super::Census::default() {
            assert!(t.elapsed() < Duration::from_secs(10), "{:?}", census());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// A proxy's secret goes with what it asks its upstream's origin, and
    /// not to another port of the same host (another origin), however a
    /// URL names it; a URL that is no address to ask is refused before
    /// anything is sent.
    #[tokio::test(flavor = "multi_thread")]
    async fn meta_fetch_a_secret_goes_to_its_upstream_s_origin_alone() {
        let (_d, app) = app();
        let (at, seen) = upstream();
        let (other, other_seen) = upstream();
        let r = proxy_repo(&app, "ms", "npm", &at);
        let origin = Address::parse(&at, Use::ProxyUpstream { format: "npm" })
            .unwrap()
            .origin()
            .unwrap();
        let s = Secret::new(SecretKind::Bearer, None, "hello").unwrap();
        app.set_upstream_secret(r.id, &origin, &s, "test").unwrap();
        let up = app.fetch.upstream(r.id, 0).await.unwrap();
        for url in [format!("{at}hello"), format!("{other}hello")] {
            assert_eq!(ask(&up, &url).await, Ok(StatusCode::OK), "{url}");
        }
        let upper = at.replace("http://", "HTTP://");
        assert_eq!(ask(&up, &format!("{upper}acme")).await, Ok(StatusCode::OK));
        assert_eq!(
            *seen.lock().unwrap(),
            [
                ("/hello".to_string(), "Bearer hello".to_string()),
                ("/acme".into(), "Bearer hello".into())
            ]
        );
        assert_eq!(
            *other_seen.lock().unwrap(),
            [("/hello".to_string(), String::new())]
        );
        let e = ask(&up, "http://u:p@127.0.0.1:9/x").await.unwrap_err();
        assert!(
            matches!(&e, UpError::Refused(w) if !w.contains(":p@")),
            "{e:?}"
        );
    }

    /// A proxy's fallbacks are reached as its upstream is: a server
    /// admin's on their own internal hosts (a fallback at localhost while
    /// the upstream is at 127.0.0.1), any other internal host refused
    /// (one a fallback's documents could name), and none of them once
    /// the addresses are not trusted. The secret for each origin goes to
    /// that origin alone: the fallback's to the fallback, the upstream's
    /// to the upstream.
    #[tokio::test(flavor = "multi_thread")]
    async fn fallback_a_proxy_s_fallbacks_are_reached_as_its_upstream_is() {
        let (_d, app) = app();
        let (at, seen) = upstream();
        let (fb, fb_seen) = upstream();
        let fb = fb.replace("127.0.0.1", "localhost");
        let r = proxy_repo(&app, "mfb", "npm", &at);
        app.engine
            .update_settings_as(
                "mfb",
                &serde_json::json!({ "fallbacks": [fb.clone()] }),
                pkgpod_engine::Trust::Admin,
            )
            .unwrap();
        let origin = |text: &str| {
            Address::parse(text, Use::ProxyUpstream { format: "npm" })
                .unwrap()
                .origin()
                .unwrap()
        };
        let secret = |v: &str| Secret::new(SecretKind::Bearer, None, v).unwrap();
        app.set_upstream_secret(r.id, &origin(&at), &secret("hello"), "test")
            .unwrap();
        app.set_upstream_secret(r.id, &origin(&fb), &secret("acme"), "test")
            .unwrap();
        let up = app.fetch.upstream(r.id, 0).await.unwrap();
        assert_eq!(ask(&up, &format!("{at}hello")).await, Ok(StatusCode::OK));
        assert_eq!(ask(&up, &format!("{fb}hello")).await, Ok(StatusCode::OK));
        assert_eq!(
            *seen.lock().unwrap(),
            [("/hello".to_string(), "Bearer hello".to_string())]
        );
        assert_eq!(
            *fb_seen.lock().unwrap(),
            [("/hello".to_string(), "Bearer acme".to_string())]
        );
        let third = ask(&up, "http://127.0.0.2:9/hello").await.unwrap_err();
        assert!(
            matches!(&third, UpError::Refused(w) if w.contains("server admins")),
            "{third:?}"
        );
        // Not trusted: neither internal host is reached.
        app.engine.set_addr_trusted("mfb", false).unwrap();
        for url in [format!("{at}acme"), format!("{fb}acme")] {
            let e = ask(&up, &url).await.unwrap_err();
            assert!(
                matches!(&e, UpError::Refused(w) if w.contains("server admins")),
                "{url}: {e:?}"
            );
        }
        assert_eq!(
            seen.lock().unwrap().len() + fb_seen.lock().unwrap().len(),
            2
        );
    }

    /// A file the coordinator keeps for a proxy shrinks its cache to its
    /// `max_mib` as it is kept, whether a request still follows it or
    /// not: its least recently used unpinned files go.
    #[tokio::test(flavor = "multi_thread")]
    async fn files_fetch_a_kept_file_holds_the_cache_to_max_mib() {
        use pkgpod_base::Digest;
        use pkgpod_engine::cache::CacheKind;
        use pkgpod_proto::fetch::{Answer, Key, Want};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = format!("http://127.0.0.1:{}/", l.local_addr().unwrap().port());
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                let mut line = String::new();
                let _ = r.read_line(&mut line);
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).is_err() || h.trim().is_empty() {
                        break;
                    }
                }
                let body = vec![u8::from(line.contains("/b.bin")); 700 << 10];
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = c.write_all(head.as_bytes());
                let _ = c.write_all(&body);
            }
        });
        let (_d, app) = app();
        let r = proxy_repo(&app, "fm", "files", &at);
        app.engine
            .update_settings("fm", &serde_json::json!({"max_mib": 1}))
            .unwrap();
        let want = |path: &str| {
            let Ok(Address::Http(u)) = Address::parse(&format!("{at}{path}"), Use::Named) else {
                panic!("{at}")
            };
            Want::new(
                Key::get(r.id, 0, path),
                CacheKind::File,
                pkgpod_proto::fetch::From::Url(u),
                4 << 30,
            )
        };
        // Read whole; then one no request follows to its end.
        let Answer::Stream(f) = app.fetch.lookup(want("a.bin")).await else {
            panic!("not streamed")
        };
        let n: usize = f
            .body()
            .map(|c| c.unwrap().len())
            .collect::<Vec<_>>()
            .await
            .iter()
            .sum();
        assert_eq!(n, 700 << 10);
        let a = app.engine.cache_get("fm", "a.bin").unwrap();
        assert!(a.is_some_and(|r| r.kind == CacheKind::File));
        drop(app.fetch.lookup(want("b.bin")).await);
        let t = std::time::Instant::now();
        while app.fetch.census().flights > 0 {
            assert!(t.elapsed() < Duration::from_secs(10), "b.bin still fetched");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // b.bin was kept (its bytes are in the store), and one of the
        // two evicted.
        let b = Digest::of(&vec![1u8; 700 << 10]);
        assert!(r.store().path(&b).exists(), "b.bin not kept");
        let kept = app.engine.cache_list("fm", "", 10).unwrap();
        assert_eq!(kept.len(), 1, "{kept:?}");
        let (files, _) = app.engine.cache_size("fm").unwrap();
        assert_eq!(files, 700 << 10, "the cache not shrunk to 1 MiB");
    }

    /// What is kept, served because the upstream failed, is logged with
    /// why: once a while for each kind of failure, as any failure of
    /// the proxy's is.
    #[tokio::test]
    async fn meta_fetch_kept_served_for_a_failure_is_logged_once_a_kind() {
        use crate::serving::proxy::tests::{Warned, get, reply, stub};
        use tracing_subscriber::layer::SubscriberExt;
        let w = Warned::default();
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(w.clone()));
        // Tracing keeps a callsite's interest from its first use, which
        // may be another test's on another thread: used once here, then
        // made again, it is logged.
        let kind = pkgpod_proto::rules::Failure::Unanswered;
        crate::serving::proxy::log_failed("mlog-first", kind, "hello");
        tracing::callsite::rebuild_interest_cache();
        let (_d, app) = app();
        let doc = br#"{"name":"hello","versions":{}}"#;
        let up = stub(move |n, _, c| match n {
            1 => reply(c, "200 OK", doc),
            2 | 3 => reply(c, "503 Service Unavailable", b""),
            _ => reply(c, "500 Internal Server Error", b""),
        });
        proxy_repo(&app, "mlog", "npm", &up);
        for _ in 0..4 {
            assert_eq!(get(&app, "/mlog/hello").await.0, 200);
        }
        let got: Vec<String> =
            w.0.lock()
                .unwrap()
                .iter()
                .filter(|m| m.starts_with("mlog: "))
                .cloned()
                .collect();
        let line = |st: &str| {
            let why = format!("the upstream answered {st} for {up}hello; what is kept is served");
            format!(
                "mlog: its upstream could not be asked: {}",
                why.escape_debug()
            )
        };
        assert_eq!(
            got,
            [
                line("503 Service Unavailable"),
                line("500 Internal Server Error")
            ]
        );
    }

    /// The backend of `app`, as its coordinator has it.
    fn wired(app: &Arc<App>) -> Wired {
        Wired {
            app: Arc::downgrade(app),
            names: Mutex::new(HashMap::new()),
        }
    }

    fn row(path: &str, kind: CacheKind, body: &[u8]) -> CacheRow {
        CacheRow {
            path: path.into(),
            kind,
            sha256: Some(pkgpod_base::Digest::of(body)),
            size: body.len() as u64,
            content_type: String::new(),
            etag: String::new(),
            last_modified: String::new(),
            fetched: 1,
            used: 1,
            pinned: false,
            name: "hello".into(),
            version: "1.0.0".into(),
        }
    }

    /// A proxy's rows are read by its id, of its upstream now; a commit
    /// is kept under its generation only, and a later one's row is not
    /// replaced by an earlier one's.
    #[test]
    fn fetch_backend_keeps_rows_by_generation_and_seq() {
        let (_d, app) = app();
        let r = proxy_repo(&app, "acme", "files", "http://127.0.0.1:9/");
        let b = wired(&app);
        assert_eq!(b.generation(r.id).unwrap(), Some(0));
        assert_eq!(b.generation(r.id + 100).unwrap(), None);
        let first = row("hello", CacheKind::Meta, b"1.0.0");
        assert_eq!(
            b.commit(r.id, 0, 10, std::slice::from_ref(&first)).unwrap(),
            Kept::Kept
        );
        let sha = |row: Option<CacheRow>| row.and_then(|r| r.sha256);
        assert_eq!(sha(b.row(r.id, "hello").unwrap()), first.sha256);
        let older = row("hello", CacheKind::Meta, b"0.9.0");
        assert_eq!(b.commit(r.id, 0, 5, &[older]).unwrap(), Kept::Newer);
        assert_eq!(
            b.commit(r.id, 1, 20, std::slice::from_ref(&first)).unwrap(),
            Kept::Changed
        );
        assert!(b.last_seq().unwrap() >= 10);
        assert!(b.store(r.id).unwrap().incoming().is_ok());
        // Another upstream: what was kept for the earlier one is none.
        app.engine
            .update_settings(
                "acme",
                &serde_json::json!({"upstream": "http://127.0.0.1:8/"}),
            )
            .unwrap();
        assert_eq!(b.generation(r.id).unwrap(), Some(1));
        assert!(b.row(r.id, "hello").unwrap().is_none());
    }

    /// A proxy over its size limit is shrunk once a file is kept, kept
    /// alone or with a document (an OCI tag's manifest at its digest).
    #[test]
    fn fetch_backend_shrinks_a_proxy_once_a_file_is_kept() {
        let (_d, app) = app();
        let r = proxy_repo(&app, "acme", "oci", "http://127.0.0.1:9/");
        app.engine
            .update_settings("acme", &serde_json::json!({"max_mib": 1}))
            .unwrap();
        let b = wired(&app);
        let tag = row("hello/manifests/1.0.0", CacheKind::Meta, b"{}");
        let mut big = row("hello/manifests/sha256:0", CacheKind::File, b"{}");
        big.size = 2 << 20;
        let k = b.commit(r.id, 0, 10, &[tag, big]).unwrap();
        assert_eq!(k, Kept::Kept);
        assert!(b.row(r.id, "hello/manifests/1.0.0").unwrap().is_some());
        assert!(b.row(r.id, "hello/manifests/sha256:0").unwrap().is_none());
    }
}
