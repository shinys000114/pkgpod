// SPDX-License-Identifier: AGPL-3.0-only

//! Requests on serving listeners: the repository by host and path, the
//! caller's right to it, and the file, listing or upload.
//!
//! - `GET <repo address>/<path>`: from the current version's served tree
//!   (or a mirror's received tree); directories as listings.
//! - `GET <repo address>/@<label or version>/<path>`: from that version.
//! - `PUT <repo address>/<anything>/<file>?<params>`: an upload (write
//!   right), taken in by the repository's format; params as the format's
//!   upload takes them (`dists=noble,jammy&component=main`). Under
//!   `@<label or version>/` it is refused before its body is taken in: a
//!   labelled version is read only (405), a label not there is not found
//!   (404); a body past the format's own limit is refused as it comes.
//!
//! A request refused before anything takes its body in has the body read
//! off and dropped first, up to 16 MiB and for a few seconds at most, so
//! that a client still sending it gets the refusal on a connection it
//! may keep (`drained`); so has what is left of one refused as it came,
//! whoever refused it, here or on the management listener
//! (`drain_refused`). Both read it off outside the limit of requests
//! at once ([`crate::ops::limit`]): the refused request's place is
//! given back first.

pub mod badge;
pub(crate) mod cooldown;
pub(crate) mod fallback;
pub mod group;
pub(crate) mod health;
pub(crate) mod history;
pub mod hosts;
pub mod mirrors;
pub mod proxy;
// Lane s (P11a): a repository's setup.sh.
pub(crate) mod setup;
pub mod state;
pub mod stats;
pub mod status;
pub(crate) mod upload;
pub mod withheld;

#[cfg(test)]
mod same_rules;

use std::path::PathBuf;
use std::sync::{Arc, LazyLock};

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Redirect, Response};
use futures_util::StreamExt;
use pkgpod_base::Digest;
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{Kind, Upload};
use serde_json::{Value, json};
use tower::ServiceExt;
use tower_http::services::ServeDir;

use pkgpod_proto::Visibility;
use pkgpod_proto::cache::{self, Class};
use pkgpod_proto::route::Label;

use crate::auth::{Caller, Role};
use crate::routes::{Hit, ServedAt};
use crate::{App, Error};

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .fallback(handle)
        // axum's extractors as large as PUT uploads, though no format
        // reads its forms with axum's Multipart now: PyPI's, pub's,
        // NuGet's, Swift's, helm's and Galaxy's are held to their limit
        // by pkgpod_proto::form.
        .layer(axum::extract::DefaultBodyLimit::max(MAX_UPLOAD as usize))
        // A 507, whoever answered it: the disks read again at once.
        .layer(axum::middleware::map_response_with_state(
            app.clone(),
            crate::ops::disk::answered,
        ))
        // The limit of requests at once, before anything else looks at
        // one; a body whose client sends nothing cut.
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            crate::ops::limit::serving,
        ))
        // Whoever refused a request, the format or the registry too:
        // what is left of its body is read off first, once its place in
        // the limit is given back.
        .layer(axum::middleware::from_fn(drain_refused))
        // Whether the server is up and ready, on every host, outside the
        // limit.
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            crate::ops::health::serving,
        ))
        // Lane s (P11a): the client address its audit rows keep.
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            crate::auth::audit::addressed,
        ))
        .with_state(app)
}

/// The caller from a Basic `Authorization` header (anonymous without one;
/// `Err` for wrong credentials), sent to `surface` (api or serving) by
/// `peer`: a password's failures are counted by the client's address
/// ([`crate::auth::lockout`]), and their answer may have to wait
/// ([`crate::auth::lockout::after_delay`]).
pub fn basic_caller(
    app: &App,
    h: &HeaderMap,
    surface: &'static str,
    peer: Option<std::net::IpAddr>,
) -> Result<Caller, Error> {
    use base64::Engine;
    let Some(v) = h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return Ok(Caller::anonymous());
    };
    // A token's last use keeps its client's address, as login locks
    // count it.
    let seen = || crate::auth::lockout::client_addr(&app.auth.trusted_proxies(), peer, h);
    // Bearer, or Token as ansible-galaxy sends it.
    if let Some(t) = v
        .strip_prefix("Bearer ")
        .or_else(|| v.strip_prefix("Token "))
    {
        return app
            .auth
            .token_seen(t.trim(), surface, &seen())
            .ok_or(Error::Unauthorized);
    }
    // A token alone, as cargo sends it.
    if v.starts_with(crate::auth::TOKEN_PREFIX) {
        return app
            .auth
            .token_seen(v.trim(), surface, &seen())
            .ok_or(Error::Unauthorized);
    }
    let (user, pw) = v
        .strip_prefix("Basic ")
        .and_then(|b| {
            base64::engine::general_purpose::STANDARD
                .decode(b.trim())
                .ok()
        })
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| {
            s.split_once(':')
                .map(|(u, p)| (u.to_string(), p.to_string()))
        })
        .ok_or(Error::Unauthorized)?;
    let addr = crate::auth::lockout::client_of(app, peer, h);
    Ok(app.auth.login(&user, &pw, surface, &addr)?)
}

/// Request path segments, percent-decoded; `None` for unsafe ones.
pub fn segments(path: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    // An encoded slash separates too (npm asks for @scope%2fname).
    let path = path.replace("%2f", "/").replace("%2F", "/");
    for raw in path.split('/').filter(|s| !s.is_empty()) {
        let s = String::from_utf8(percent_decode(raw)).ok()?;
        if s == "." || s == ".." || s.contains(['\0', '\\', '/']) {
            return None;
        }
        out.push(s);
    }
    Some(out)
}

pub use pkgpod_base::percent::{percent_decode, percent_encode};

pub fn html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// A repository's URL as a request reached it, ending in `/`: its
/// address's scheme and path, with the host (and port) asked when the
/// address names no port; else the scheme (behind a proxy, as it says),
/// the host asked and the repository's path. For URLs a registry hands
/// its clients (npm tarballs, cargo's index and downloads).
pub(crate) fn client_base(
    route: Option<&ServedAt>,
    host: &str,
    base: &[String],
    req: &Request,
) -> String {
    match route {
        Some(r) => {
            let mut u = r.url();
            // An IPv6 literal's host holds a ':' without naming a port.
            if !r.names_port()
                && host
                    .to_ascii_lowercase()
                    .starts_with(&format!("{}:", r.host))
            {
                u = u.replacen(&format!("://{}/", r.host), &format!("://{host}/"), 1);
            }
            u
        }
        None => {
            let scheme = req
                .headers()
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .filter(|s| *s == "https" || *s == "http")
                .unwrap_or("http");
            let mut u = format!("{scheme}://{host}/");
            for b in base {
                u.push_str(&percent_encode(b));
                u.push('/');
            }
            u
        }
    }
}

/// The dnf repository file of an RPM repository's group.
pub(crate) fn rpm_repo_file(repo: &pkgpod_engine::RepoInfo, base: &str, group: &str) -> String {
    let public = Visibility::of(repo).is_public();
    let sign = repo
        .settings
        .get("sign")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let id = format!("{}-{group}", repo.name).replace('.', "-");
    let key_url = if public {
        format!("{base}key.asc")
    } else {
        // dnf fetches gpgkey without username and password.
        let (scheme, rest) = base.split_once("://").unwrap_or(("https", base));
        format!("{scheme}://token:<token>@{rest}key.asc")
    };
    let mut s = String::new();
    if !public {
        s.push_str(
            "# Replace <token> with a pkgpod token that may read this repository.
",
        );
    }
    s.push_str(&format!(
        "[{id}]
name={} {group}
baseurl={base}{group}/
enabled=1
gpgcheck=0
",
        repo.name
    ));
    if sign {
        s.push_str(&format!(
            "repo_gpgcheck=1
gpgkey={key_url}
"
        ));
    }
    if !public {
        s.push_str(
            "username=token
password=<token>
",
        );
    }
    s
}

/// A registry's address seen from a browser: how its clients use it,
/// revalidated ([`Class::Note`]): a change to the repository changes
/// it.
pub(crate) fn client_note(st: StatusCode, text: String) -> Response {
    let mut r = (
        st,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        text,
    )
        .into_response();
    cache::set(r.headers_mut(), Class::Note, st);
    r
}

/// A path of a files tree with its links followed (a link names another
/// path of the same tree; at most 8 are followed): the entry it comes to.
pub(crate) fn resolve_links(
    objs: &pkgpod_engine::Objects,
    root: &Digest,
    path: &str,
) -> pkgpod_engine::Result<Option<Entry>> {
    Ok(resolve_links_at(objs, root, path)?.map(|(_, e)| e))
}

/// [`resolve_links`], with the path the entry is really at
/// ([`pkgpod_engine::Objects::follow`]).
pub(crate) fn resolve_links_at(
    objs: &pkgpod_engine::Objects,
    root: &Digest,
    path: &str,
) -> pkgpod_engine::Result<Option<(String, Entry)>> {
    objs.follow(root, path)
}

/// Answers `r` to `req`, refused before anything read its body: what
/// the client sends with it is read (and dropped) first, up to
/// [`DRAIN_BODY`] and for [`DRAIN_TIME`] at most, by [`drain_refused`]
/// once the request's place in the limit of requests at once is given
/// back. `req` is dropped here, which hands its body back to it, and
/// `r` is marked to be read off whatever its status (the console's
/// error parts are 200). A refusal sent while the client is still
/// uploading closes the connection under it: the client reports a
/// reset instead of the refusal's reason, and a connection it would
/// keep is lost. A larger body (by its Content-Length, or as it comes),
/// one still coming after [`DRAIN_TIME`], is read no further, nor one
/// whose client waits to be asked for it (`Expect: 100-continue`: it is
/// answered at once, not asked): `r` then says the connection closes
/// after it. A body that cannot be read is answered as before (its
/// connection is closed too). Not over HTTP/2 or later, nor for a 429
/// or a 503 ([`rest_drained`]), nor for a request taken while its pool
/// was more than half used ([`crate::ops::limit::Busy`]): `r` then says
/// the connection closes, at once.
pub(crate) async fn drained(req: Request, mut r: Response) -> Response {
    use axum::body::HttpBody;
    if req.version() >= axum::http::Version::HTTP_2 || req.body().is_end_stream() {
        return r;
    }
    if req.extensions().get::<crate::ops::limit::Busy>().is_some() {
        r.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
        return r;
    }
    r.extensions_mut().insert(Drain);
    r
}

/// The mark of an answer whose request's body is to be read off
/// ([`drained`]), whatever its status.
#[derive(Clone, Copy)]
struct Drain;

/// Answers `r` once what is left of a refused body is read off
/// ([`drained`], [`drain_refused`]), of which `read` bytes were read
/// already (they count toward [`DRAIN_BODY`]), of a request of HTTP
/// `version`; `asks`, whether its client still waits to be asked for
/// it. Over HTTP/2 or later `r` is answered at once, as it is: it ends
/// its own stream only, and the connection goes on, so there is none to
/// save. A 429 or a 503 sheds load: none of the body is read, as if
/// its client waited to be asked (the connection closes after it).
async fn rest_drained(
    version: axum::http::Version,
    asks: bool,
    body: Body,
    read: u64,
    mut r: Response,
) -> Response {
    if version >= axum::http::Version::HTTP_2 {
        return r;
    }
    let busy = matches!(
        r.status(),
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
    );
    if !drain(asks || busy, body, read).await {
        r.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    r
}

/// Whether a request's client waits to be asked for its body.
fn asks(h: &HeaderMap) -> bool {
    h.get(header::EXPECT)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue"))
}

/// Reads (and drops) the rest of a body of which `read` bytes were read,
/// for [`rest_drained`]: whether it was read, to its end or to where it could
/// not be read; not where it is larger than [`DRAIN_BODY`] in all, still
/// comes after [`DRAIN_TIME`], or its client waits to be asked for it.
async fn drain(asks: bool, body: Body, read: u64) -> bool {
    use axum::body::HttpBody;
    if body.is_end_stream() {
        return true;
    }
    if asks || read.saturating_add(body.size_hint().lower()) > DRAIN_BODY {
        return false;
    }
    let rest = async move {
        let mut read = read;
        let mut chunks = body.into_data_stream();
        while let Some(chunk) = chunks.next().await {
            let Ok(chunk) = chunk else {
                return true;
            };
            read += chunk.len() as u64;
            if read > DRAIN_BODY {
                return false;
            }
        }
        true
    };
    tokio::time::timeout(DRAIN_TIME, rest)
        .await
        .unwrap_or(false)
}

/// The most of a refused request's body read before answering.
const DRAIN_BODY: u64 = 16 << 20;
/// The longest a refused request's body is read before answering, in
/// all: a client that sends it slowly holds the connection no longer (an
/// anonymous caller at a private repository is answered then, where it
/// was at once before bodies were read off).
const DRAIN_TIME: std::time::Duration = std::time::Duration::from_secs(5);

/// Serves `req` with `next`, then reads off what is left of its body
/// if the answer refuses it (a 4xx or 5xx, or one [`drained`] marked)
/// and does not already say the connection closes (the bytes its
/// handler read count toward [`DRAIN_BODY`]): whoever answered, a
/// format's protocol, the registry (its own refusals, and the server's
/// 404 when the repository a name went to is gone), a body refused past
/// its limit as it came, the management listener. Outside the limit of
/// requests at once: the request's place is given back before its body
/// is read off. Not if the handler still holds the body (a task of its
/// own reads it): one [`drained`] marked then says the connection
/// closes. Not over HTTP/2 or later, nor for a 429 or a 503
/// ([`rest_drained`]).
pub(crate) async fn drain_refused(req: Request, next: axum::middleware::Next) -> Response {
    use axum::body::HttpBody;
    if req.body().is_end_stream() {
        return next.run(req).await;
    }
    let asks = asks(req.headers());
    let version = req.version();
    let (parts, body) = req.into_parts();
    let (body, lent) = pkgpod_proto::body::lend(pkgpod_proto::body::boxed(body));
    let mut r = next.run(Request::from_parts(parts, Body::new(body))).await;
    let marked = r.extensions_mut().remove::<Drain>().is_some();
    let refused = marked || r.status().is_client_error() || r.status().is_server_error();
    let closes = r
        .headers()
        .get(header::CONNECTION)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"close"));
    if !refused || closes {
        return r;
    }
    let Some(left) = lent.left() else {
        if marked && version < axum::http::Version::HTTP_2 {
            r.headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        return r;
    };
    // Asked for, its client was told to send it.
    rest_drained(
        version,
        asks && !left.asked,
        Body::new(left.body),
        left.read,
        r,
    )
    .await
}

/// The answer to new bytes refused as their disk is too full
/// ([`crate::ops::disk::Disks::takes`], `e`): 507 in its words, which
/// say how full and the threshold and name no path; as the registry's
/// errors are for an image (`oci`).
pub(crate) fn full(e: &Error, oci: bool) -> Response {
    let st = StatusCode::INSUFFICIENT_STORAGE;
    let mut r = if oci {
        let body =
            json!({"errors": [{"code": "UNKNOWN", "message": e.to_string(), "detail": null}]});
        let mut r = (st, axum::Json(body)).into_response();
        r.headers_mut().insert(
            "Docker-Distribution-API-Version",
            HeaderValue::from_static("registry/2.0"),
        );
        r
    } else {
        (st, format!("{e}\n")).into_response()
    };
    cache::set(r.headers_mut(), Class::Error, st);
    r
}

pub(crate) fn status(s: StatusCode) -> Response {
    (s, s.canonical_reason().unwrap_or("")).into_response()
}

pub(crate) fn deny(c: &Caller) -> Response {
    if c.is_anonymous() {
        let mut r = status(StatusCode::UNAUTHORIZED);
        r.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"pkgpod\""),
        );
        r
    } else {
        // Authenticated but without a right: as if it were not there.
        status(StatusCode::NOT_FOUND)
    }
}

/// The setting that says where a repository of kind `kind` fetches
/// from: a proxy's `upstream`, a mirror's `source` (none for others).
pub(crate) fn address_setting(kind: Kind) -> Option<&'static str> {
    match kind {
        Kind::Proxy => Some("upstream"),
        Kind::Mirror => Some("source"),
        _ => None,
    }
}

/// The settings that say where a repository of kind `kind` fetches
/// from: a proxy's `upstream` and `fallbacks`, a mirror's `source` (none
/// for others).
pub(crate) fn fetched_settings(kind: Kind) -> &'static [&'static str] {
    match kind {
        Kind::Proxy => &["upstream", "fallbacks"],
        Kind::Mirror => &["source"],
        _ => &[],
    }
}

/// Whether caller `c` may see where `r` fetches from (its
/// [`fetched_settings`]): those who may write it may, who manage a
/// proxy's cache and sync a mirror. Anyone else, a reader of a public
/// one too, is not told the address, which may be a host of an inside
/// network, unless its `show_upstream` setting (a mirror's or a
/// proxy's) says its readers may see it too: those who have logged in,
/// never a caller who has not. Every place that shows it to a caller
/// asks this: the host index, `mirrors.json`, the API's repository and
/// jobs, the console's pages. What a proxy answers its clients names no
/// upstream at all, the same to everyone (see
/// [`proxy::upstream_failed`]).
pub(crate) fn sees_upstream(app: &App, c: &Caller, r: &pkgpod_engine::RepoInfo) -> bool {
    let shown = matches!(r.kind, Kind::Proxy | Kind::Mirror)
        && r.setting_bool("show_upstream")
        && !c.is_anonymous();
    match role(app, c, r) {
        Some(Role::Read) => shown,
        role => role >= Some(Role::Write),
    }
}

/// A 405 that says what is allowed there.
fn not_allowed(allow: &'static str) -> Response {
    let mut r = status(StatusCode::METHOD_NOT_ALLOWED);
    r.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static(allow));
    r
}

/// Whether `host`'s root is the address of a repository of another
/// format than OCI's: what of `/v2/` the registry does not claim there
/// is that repository's (a Conan remote's API is under `/v2/` too).
fn other_root(table: &crate::routes::Table, host: &str) -> bool {
    matches!(table.route(host, &[]), Hit::Repo { repo, .. } if !table.is_oci(&repo))
}

async fn handle(State(app): State<Arc<App>>, req: Request) -> Response {
    let method = req.method().clone();
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(String::from)
        .or_else(|| req.uri().authority().map(|a| a.to_string()))
        .unwrap_or_default();
    // One leading slash: redirects built from the path (a directory's
    // trailing slash) are then never to //<another host>/.
    let raw_path = format!("/{}", req.uri().path().trim_start_matches('/'));
    let table = match app.routes() {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };
    // `/v2/<name>` the OCI registry claims is its, whatever the host's
    // root; the rest of `/v2/` is the registry's path (refused there but
    // for what a repository there might take) only where the host's root
    // is no other format's repository, else that repository's.
    let v2 = req.uri().path() == "/v2" || req.uri().path().starts_with("/v2/");
    let claimed = v2
        && segments(&raw_path)
            .is_some_and(|p| crate::protocols::oci::claims(&table, &host, &p[1..]));
    let registry = claimed || (v2 && !other_root(&table, &host));
    if method != Method::GET
        && method != Method::HEAD
        && method != Method::PUT
        && method != Method::POST
        && method != Method::DELETE
        && !registry
    {
        // A host's root is read only, whatever the method. A shared
        // prefix below it answers as any other path does, as it must to
        // one who may read nothing under it (the caller is not known
        // yet).
        let r = if segments(&raw_path)
            .is_some_and(|p| p.is_empty() && matches!(table.route(&host, &p), Hit::Index(_)))
        {
            not_allowed("GET, HEAD")
        } else {
            status(StatusCode::METHOD_NOT_ALLOWED)
        };
        return drained(req, r).await;
    }
    let Some(path) = segments(&raw_path) else {
        return drained(req, status(StatusCode::BAD_REQUEST)).await;
    };
    // A browser sends cached Basic credentials with a form posted from any
    // site; it also says where the form came from. Writes from another
    // origin are refused (clients outside browsers send no Origin).
    if crate::api::cross_site_write(&method, req.headers(), &host) {
        return drained(req, status(StatusCode::FORBIDDEN)).await;
    }
    // Terraform's and OpenTofu's service discovery, at the host's root:
    // a registry the caller may read, else the path as any other, which
    // then varies on credentials on every host, one with no registry too
    // (another caller may be told of one; and its headers are not to tell
    // that one is there).
    let discovery = path.len() == 2
        && path[0] == ".well-known"
        && path[1] == "terraform.json"
        && matches!(method, Method::GET | Method::HEAD);
    let badge = path.len() > 3
        && path[..3]
            .iter()
            .zip(crate::serving::badge::PREFIX)
            .all(|(a, b)| a == b)
        && matches!(method, Method::GET | Method::HEAD);
    // Lane w (P9f): a share link, at every host's root, where no file of
    // a repository is: the link is the credential, whoever sends it; it
    // answers for the host of its repository's address alone.
    if path.len() == 4
        && path[..3]
            .iter()
            .zip(crate::api::share::SERVED)
            .all(|(a, b)| a == b)
        && matches!(method, Method::GET | Method::HEAD)
    {
        let secret = path[3].clone();
        return crate::api::share::share_served(app.clone(), host, secret, req).await;
    }
    // Lane k (P12a): the server's logo, at every host's root beside the
    // badges, to anyone: the public pages here show it.
    if path
        .iter()
        .map(String::as_str)
        .eq(crate::ops::brand::SERVED)
        && matches!(method, Method::GET | Method::HEAD)
    {
        let asked = crate::ops::brand::asked_version(req.uri().query()).map(String::from);
        return crate::ops::brand::answer(&app, asked.as_deref()).await;
    }
    // Where the path goes when nothing before answers it: a repository
    // is looked up with the caller, below.
    let hit = table.route(&host, &path);
    let reaches = match &hit {
        Hit::Repo { repo, .. } if !claimed && !badge && !discovery => Some(repo.clone()),
        _ => None,
    };
    // Checking a password is slow on purpose: off the async threads, and
    // with it the repository the request reaches and the caller's role
    // on it (queries), in the same call.
    let authorized = req.headers().contains_key(header::AUTHORIZATION);
    // A NuGet API key is a caller's credential as Authorization is: the
    // answer is the key holder's, and another key's may be another.
    let keyed = req.headers().contains_key(API_KEY);
    let (caller, found) = if authorized {
        let (app2, h) = (app.clone(), req.headers().clone());
        let peer = crate::auth::lockout::peer_of(req.extensions());
        let both = pkgpod_proto::client::spawn_blocking(move || {
            let c = basic_caller(&app2, &h, "serving", peer)?;
            let found = reaches.map(|r| repo_and_role(&app2, &c, &r));
            Ok::<_, Error>((c, found))
        });
        match both.await {
            Ok(Ok(both)) => both,
            // Logins locked: told so, with the time left. A right
            // password of a user who signs in in two steps: told to use
            // a token.
            Ok(Err(e @ (Error::LoginLocked(_) | Error::TokenRequired))) => {
                return drained(req, e.into_response()).await;
            }
            Ok(Err(e @ Error::LoginFailed(_))) => {
                crate::auth::lockout::after_delay(e).await;
                return drained(req, deny(&Caller::anonymous())).await;
            }
            _ => return drained(req, deny(&Caller::anonymous())).await,
        }
    } else {
        (Caller::anonymous(), None)
    };
    if discovery
        && let Some((prefix, shared)) =
            crate::protocols::terraform::discovered(&app, &caller, &table, &host).await
    {
        let mut r = crate::protocols::terraform::discovery(&prefix).map(axum::body::Body::new);
        vary_on_caller(&mut r, authorized, keyed, shared);
        return r;
    }
    // Badges, at every host's root.
    if badge {
        let (app2, rest) = (app.clone(), path[3..].to_vec());
        let q = req.uri().query().unwrap_or("").to_string();
        let inm = req
            .headers()
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        return pkgpod_proto::client::spawn_blocking(move || {
            crate::serving::badge::serve(&app2, &caller, &rest, &q, inm.as_deref())
        })
        .await
        .unwrap_or_else(|_| status(StatusCode::INTERNAL_SERVER_ERROR));
    }
    if let Some(r) = mirrors::answer(&app, &caller, &host, &path, &method).await {
        return r;
    }
    if let Some(r) = state::serve(&app, &caller, &method, &path, req.headers()).await {
        return r;
    }
    if claimed {
        let rest = path[1..].to_vec();
        let reading = matches!(method, Method::GET | Method::HEAD);
        // Whether the repository the name goes to answers alike to every
        // caller, off the async threads. None: the version check does; a
        // name of none is answered as a private repository's, which its
        // headers too must not tell apart.
        let shared = match crate::protocols::oci::claimed(&table, &host, &rest) {
            Some(repo) => {
                let app2 = app.clone();
                pkgpod_proto::client::spawn_blocking(move || {
                    app2.served(&repo)
                        .ok()
                        .is_none_or(|s| visibility(&app2, &s.repo).is_public())
                })
                .await
                .unwrap_or(false)
            }
            None => rest.is_empty(),
        };
        // An image of a repository on a storage found offline, to a
        // caller who may read it.
        if app.engine.any_offline()
            && let Some(repo) = crate::protocols::oci::claimed(&table, &host, &rest)
        {
            let (app2, c) = (app.clone(), caller.clone());
            let off = pkgpod_proto::client::spawn_blocking(move || {
                app2.served(&repo).ok().is_some_and(|s| {
                    role(&app2, &c, &s.repo).is_some()
                        && crate::api::storages::offline(&app2, &s.repo)
                })
            })
            .await
            .unwrap_or(true);
            if off {
                return drained(req, crate::api::storages::unavailable()).await;
            }
        }
        // A registry write is never run dry (the blob or manifest would
        // be stored): refused as the tree's other format writes are.
        if !matches!(method, Method::GET | Method::HEAD)
            && crate::api::dry_run::asked(req.uri().query())
        {
            let e = Error::Invalid(
                "dry_run: only a PUT of a file to the repository's address, or an upload to \
                 the API, is run dry; this write would be made"
                    .into(),
            );
            return drained(req, e.into_response()).await;
        }
        // New bytes to an image whose disk, or the data directory's, is
        // too full, from a caller who may write it: refused before the
        // body is read, in the registry's words (a delete goes on). Any
        // other caller is answered as ever: challenged, or refused.
        if app.disk.refusing()
            && matches!(method, Method::POST | Method::PUT | Method::PATCH)
            && let Some(repo) = crate::protocols::oci::claimed(&table, &host, &rest)
        {
            let (app2, c) = (app.clone(), caller.clone());
            let refused = pkgpod_proto::client::spawn_blocking(move || {
                let s = app2.served(&repo).ok()?;
                let writes = s.repo.kind == Kind::Hosted
                    && role(&app2, &c, &s.repo).is_some_and(|r| r >= Role::Write);
                writes.then(|| app2.disk.takes(&s.repo.storage).err())?
            })
            .await
            .ok()
            .flatten();
            if let Some(e) = refused {
                return drained(req, full(&e, true)).await;
            }
        }
        // Lane d (P10b): new bytes to an image past its repository's
        // quota that refuses, from a caller who may write it: refused
        // before the body, as the last measure and the bytes it says it
        // sends tell. Its repository (by id and name), where its quota
        // refuses: a refusal at commit is told in the server's words.
        let mut quota_of = None;
        if matches!(method, Method::POST | Method::PUT | Method::PATCH)
            && let Some(repo) = crate::protocols::oci::claimed(&table, &host, &rest)
        {
            let (app2, c) = (app.clone(), caller.clone());
            let adding = content_length(req.headers());
            let checked = pkgpod_proto::client::spawn_blocking(move || {
                let s = app2.served(&repo).ok()?;
                let writes = s.repo.kind == Kind::Hosted
                    && pkgpod_engine::quota::refuses(&s.repo)
                    && role(&app2, &c, &s.repo).is_some_and(|r| r >= Role::Write);
                writes.then(|| {
                    let refused = crate::ops::quota::room(&app2, &s.repo, adding).err();
                    ((s.repo.id, s.repo.name.clone()), refused)
                })
            })
            .await
            .ok()
            .flatten();
            if let Some((at, refused)) = checked {
                if let Some(e) = refused {
                    return drained(req, crate::ops::quota::answer(&e.told(), true)).await;
                }
                quota_of = Some(at);
            }
        }
        let who = caller.name().to_string();
        let mut r = match crate::protocols::oci::handle(
            app.clone(),
            crate::protocols::who(&app, &caller),
            &host,
            table.clone(),
            &rest,
            req.map(pkgpod_proto::body::boxed),
        )
        .await
        {
            Some(r) => r.map(axum::body::Body::new),
            None => status(StatusCode::NOT_FOUND),
        };
        if let Some((id, name)) = &quota_of {
            r = crate::ops::quota::rewrite(&app, (*id, name), &who, r, |said| {
                crate::ops::quota::answer(said, true)
            });
        }
        // What a tag names, the tags and referrers lists and the catalog
        // change in place: revalidated, as other indexes are (blobs say
        // how long they keep).
        if reading && r.status().is_success() && !r.headers().contains_key(header::CACHE_CONTROL) {
            r.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        }
        if authorized || !shared {
            private(&mut r);
        }
        return r;
    }
    if registry && method != Method::GET && method != Method::HEAD && method != Method::PUT {
        // Not the registry's: what a repository whose address covers
        // the path might take.
        return drained(req, not_allowed("GET, HEAD, PUT")).await;
    }
    match hit {
        Hit::None => nothing_here(req, authorized, keyed, !discovery).await,
        Hit::Index(list) => {
            // A shared prefix above repositories the caller may read none
            // of is answered as a path with nothing there, which would
            // otherwise tell that something it may not read is there (a
            // host's root is on every host).
            if !path.is_empty()
                && !crate::serving::hosts::lists_any(&app, &caller, &list.here).await
            {
                return nothing_here(req, authorized, keyed, !discovery).await;
            }
            if method != Method::GET && method != Method::HEAD {
                // Read only, as a group or a proxy is: it says so.
                return drained(req, not_allowed("GET, HEAD")).await;
            }
            // The repositories here, whatever their format, with what they
            // are and how to use them; a host's root has its page's notes.
            crate::serving::hosts::index(
                &app,
                &caller,
                &host,
                &raw_path,
                list,
                method == Method::HEAD,
            )
            .await
        }
        Hit::Repo {
            repo,
            rel,
            base,
            route,
        } => {
            // The repository, the caller's role on it and whether its
            // answers are the same to every caller, once, off the async
            // threads (the role is a query): found with the caller where
            // it logged in.
            let found = match found {
                Some(f) => Ok(f),
                None => {
                    let (app2, c) = (app.clone(), caller.clone());
                    pkgpod_proto::client::spawn_blocking(move || repo_and_role(&app2, &c, &repo))
                        .await
                }
            };
            let (served, role, shared) = match found {
                Ok(Some(found)) => found,
                Ok(None) => return nothing_here(req, authorized, keyed, !discovery).await,
                Err(_) => return status(StatusCode::INTERNAL_SERVER_ERROR),
            };
            let at = At {
                version: served.current.clone(),
                label: None,
                served,
                role,
                caller,
                rel,
                base,
                route,
                host,
                raw_path,
                via: None,
            };
            let mut r = serve_repo(app, at, req).await;
            vary_on_caller(&mut r, authorized, keyed, shared && !discovery);
            r
        }
    }
}

/// Repository `repo` as it is served, caller `c`'s role on it and
/// whether its answers are the same to every caller (it is public);
/// None if it is not there.
fn repo_and_role(app: &App, c: &Caller, repo: &str) -> Option<(crate::Served, Option<Role>, bool)> {
    let served = app.served(repo).ok()?;
    let vis = visibility(app, &served.repo);
    let role = app.auth.role(c, repo, vis);
    Some((served, role, vis.is_public()))
}

/// What a path no repository holds answers: 404, kept out of shared
/// caches for a caller with credentials, or for every caller where it
/// is not `shared` ([`vary_on_caller`]).
async fn nothing_here(req: Request, authorized: bool, keyed: bool, shared: bool) -> Response {
    let mut r = status(StatusCode::NOT_FOUND);
    vary_on_caller(&mut r, authorized, keyed, shared);
    drained(req, r).await
}

/// The header NuGet's clients send a token in, in place of
/// Authorization (dotnet nuget push's key; a client may send it with
/// every request), which a feed reads as its caller's.
const API_KEY: &str = "X-NuGet-ApiKey";

/// Keeps answer `r` out of shared caches ([`private`]) where it is not
/// the same to every caller: its request carried credentials
/// (`authorized`, `keyed`: a NuGet key, which it varies on too), or
/// what it answers for is not `shared`. A path no repository holds is
/// answered so too: a caller with credentials gets the 404 a private
/// repository's gives one without a role, its headers alike.
fn vary_on_caller(r: &mut Response, authorized: bool, keyed: bool, shared: bool) {
    if authorized || keyed || !shared {
        private(r);
    }
    if keyed {
        r.headers_mut()
            .append(header::VARY, HeaderValue::from_static(API_KEY));
    }
}

/// Repository `repo`'s effective visibility, the floor of every
/// caller's role on it ([`pkgpod_proto::gate::visibility`]): its
/// `visibility` setting, and of a group the least open of that and every
/// member it lists (one not there: private). Only a public one's answers
/// are the same to every caller, so that a shared cache may keep them.
/// Every place that tells who may read a repository asks this: the
/// rights at its address, its badges, status and How to install, the host
/// index, the API, the console and the metrics.
pub(crate) fn visibility(app: &App, repo: &pkgpod_engine::RepoInfo) -> Visibility {
    pkgpod_proto::gate::visibility(repo, |m| {
        app.served(m)
            .map_or(Visibility::Private, |s| Visibility::of(&s.repo))
    })
}

/// Caller `c`'s role on repository `r`, of its effective [`visibility`].
pub(crate) fn role(app: &App, c: &Caller, r: &pkgpod_engine::RepoInfo) -> Option<Role> {
    app.auth.role(c, &r.name, visibility(app, r))
}

/// Keeps an answer out of shared caches: one of a repository that is
/// not public, or to a request with credentials. A cache in between
/// (a CDN keys on the URL alone) would hand it to the next client asking
/// for the URL, with or without a right to it; the client's own cache
/// may keep it as long as it said.
pub(crate) fn private(r: &mut Response) {
    let ok = r.status().is_success();
    let h = r.headers_mut();
    let cc = match h.get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()) {
        Some(v) => match v.strip_prefix("public") {
            Some(rest) => Some(format!("private{rest}")),
            // no-cache alone lets a shared cache keep the answer and
            // ask again with whoever comes next (a CDN with a rule to
            // cache everything does); no-store keeps nothing anyway.
            None if !v.contains("private") && !v.contains("no-store") => {
                Some(format!("private, {v}"))
            }
            None => None,
        },
        None => ok.then(|| "private".to_string()),
    };
    if let Some(v) = cc.and_then(|v| HeaderValue::from_str(&v).ok()) {
        h.insert(header::CACHE_CONTROL, v);
    }
    h.append(header::VARY, HeaderValue::from_static("Authorization"));
}

/// A request's Accept as one list: its field lines joined by commas, as
/// RFC 9110 (5.3) reads a list field sent on more lines than one (a
/// client or a proxy on the way may split it), not the first line
/// alone. A line that is not text is left out; None without a line.
pub(crate) fn accept_of(h: &HeaderMap) -> Option<String> {
    list_of(h, header::ACCEPT)
}

/// Whether a request's Accept names `text/html` itself, first (a
/// browser's): not through a wildcard alone, and not below q=1, as a
/// package tool names it as what it takes last.
pub(crate) fn wants_html(h: &HeaderMap) -> bool {
    accept_of(h).is_some_and(|a| {
        a.split(',').any(|item| {
            let mut parts = item.split(';');
            let html = parts
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("text/html"));
            let lower = parts.any(|p| {
                let p = p.trim();
                p.get(..2).is_some_and(|k| k.eq_ignore_ascii_case("q="))
                    && p[2..].trim().parse::<f32>().is_ok_and(|q| q < 1.0)
            });
            html && !lower
        })
    })
}

/// Where a browser's visit of public repository `s`'s address goes
/// instead of its own page, as the server's `public_pages` says
/// ([`crate::ops::settings::public_pages_console`]): the console's
/// page for it, for a GET of its root (`rel` none, `raw_path` ending
/// in `/`) at its current version, without a label or a query, where
/// its own page would be; None anywhere else.
async fn console_page(
    app: &Arc<App>,
    s: &crate::Served,
    version: &pkgpod_engine::Version,
    rel: &[String],
    raw_path: &str,
    query: &str,
    method: &Method,
) -> Option<String> {
    let labelled = raw_path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .is_some_and(|l| l.starts_with('@'));
    let current = s.current.as_ref().map(|c| c.seq) == Some(version.seq);
    if method != Method::GET
        || !rel.is_empty()
        || !raw_path.ends_with('/')
        || !query.is_empty()
        || s.repo.kind != Kind::Hosted
        || labelled
        || !current
    {
        return None;
    }
    let (app, r) = (app.clone(), s.repo.clone());
    pkgpod_proto::client::spawn_blocking(move || {
        if !visibility(&app, &r).is_public() {
            return None;
        }
        let base = crate::ops::settings::public_pages_console(&app.db)?;
        Some(format!("{base}/r/{}", percent_encode(&r.name)))
    })
    .await
    .ok()
    .flatten()
}

/// A request's If-None-Match as one list, as [`accept_of`] reads Accept.
fn inm_of(h: &HeaderMap) -> Option<String> {
    list_of(h, header::IF_NONE_MATCH)
}

/// The lines of list field `name` joined by commas (RFC 9110, 5.3), but
/// those that are not text; None without a line.
fn list_of(h: &HeaderMap, name: header::HeaderName) -> Option<String> {
    let lines: Vec<&str> = h
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    (!lines.is_empty()).then(|| lines.join(","))
}

pub(crate) use pkgpod_proto::cache::inm_matches;

/// What a leading `@` segment of a request named ([`take_label`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Named {
    /// None was taken: the current version is asked.
    Current,
    /// A label, or a version number (`@12`, `@v12`).
    Label,
    /// A time (`@YYYYMMDDTHHMMSSZ`, `@YYYYMMDD` for the end of that UTC
    /// day): the version current then, whose number a read is sent to.
    Time,
}

/// Takes a leading `@<label>` segment off `rel`: the version to answer
/// from, and what named it; `None` for a label that is not there. A
/// segment shaped like a time names the version current then
/// ([`pkgpod_engine::Engine::resolve_at`]; a time to come, the one
/// current now): none before the first version or where retention took
/// the one current then, nor for a date that is no date (no label has
/// a time's shape, and no version so high a number). Only for a caller
/// with a role: for others the segment stays, and they are refused as
/// for any of their requests, so whether a label is there is not told
/// to them.
pub(crate) async fn take_label(
    app: &Arc<App>,
    served: &crate::Served,
    role: Option<Role>,
    rel: &mut Vec<String>,
) -> Option<(Option<pkgpod_engine::Version>, Named)> {
    let label = rel.first().and_then(|f| f.strip_prefix('@'));
    let (Some(label), Some(_)) = (label, role) else {
        return Some((served.current.clone(), Named::Current));
    };
    let (v, named) = if pkgpod_engine::time_shaped(label) {
        let at = pkgpod_engine::time_address(label)?.min(pkgpod_base::now());
        let (app, name) = (app.clone(), served.repo.name.clone());
        let v = pkgpod_proto::client::spawn_blocking(move || app.engine.resolve_at(&name, at));
        (v.await.ok()?.ok()?, Named::Time)
    } else {
        (app.labelled(&served.repo.name, label).ok()?, Named::Label)
    };
    rel.remove(0);
    Some((Some(v), named))
}

/// The answer to a read at a time's address (`@<time>/<path>`, where
/// the dispatch found `at.version` current then): a 302 to the same
/// path, with its query, at that version's number, an absolute path on
/// the host asked, so the scheme the client came by stays. Found again
/// each time (no-cache), as a version to come, or retention, changes it.
fn to_number(at: &At, req: &Request) -> Response {
    let seq = at.version.as_ref().map_or(0, |v| v.seq);
    let mut u = String::from("/");
    for s in at.base.iter().map(|s| percent_encode(s)) {
        u.push_str(&s);
        u.push('/');
    }
    u.push_str(&format!("@{seq}/"));
    let rest: Vec<String> = at.rel.iter().map(|s| percent_encode(s)).collect();
    u.push_str(&rest.join("/"));
    if !rest.is_empty() && at.raw_path.ends_with('/') {
        u.push('/');
    }
    if let Some(q) = req.uri().query() {
        u.push('?');
        u.push_str(q);
    }
    let mut r = status(StatusCode::FOUND);
    match HeaderValue::from_str(&u) {
        Ok(v) => r.headers_mut().insert(header::LOCATION, v),
        Err(_) => return status(StatusCode::BAD_REQUEST),
    };
    cache::set(r.headers_mut(), Class::Index, StatusCode::FOUND);
    r
}

/// The repository's URL as the request reached it, ending in `/`, with
/// the label the dispatch took (`@<label>/`): where a client of a
/// labelled version reads it.
pub(crate) fn labelled_base(at: &At, req: &Request) -> String {
    let mut u = client_base(at.route.as_ref(), &at.host, &at.base, req);
    if let Some(l) = &at.label {
        u.push_str(&format!("{}/", percent_encode(l)));
    }
    u
}

/// What the note the server writes at a repository's address (a GET
/// or a HEAD of nothing under it) declares: a read, refused in the
/// server's words, as the tree's are.
pub(crate) fn note_route() -> pkgpod_proto::Route {
    pkgpod_proto::Route::new(pkgpod_proto::Need::READ).words(pkgpod_proto::route::Words::Server)
}

/// Whether `method` at `rel` is the note the server writes at a
/// repository's address ([`note_route`]).
pub(crate) fn is_note(method: &Method, rel: &[String]) -> bool {
    rel.is_empty() && matches!(*method, Method::GET | Method::HEAD)
}

/// A repository's request, once its route is found.
#[derive(Clone)]
pub(crate) struct At {
    pub served: crate::Served,
    /// The caller's role on the repository (a group's readers read its
    /// members through it).
    pub role: Option<Role>,
    pub caller: Caller,
    pub rel: Vec<String>,
    pub base: Vec<String>,
    pub route: Option<ServedAt>,
    pub host: String,
    pub raw_path: String,
    /// The version the request is answered from: the current one, or
    /// the one a label names where its route's rule took the label off
    /// `rel` ([`Label::Leading`]).
    pub version: Option<pkgpod_engine::Version>,
    /// The `@<label>` segment its route's rule took off `rel`, which
    /// the answer's URLs keep; none where it took none.
    pub label: Option<String>,
    /// The group the request was sent to, where it is a write relayed
    /// into the group's deploy member, this repository
    /// ([`group::from_write`]): what it writes is guarded as written
    /// through the group ([`crate::protocols::writer`]).
    pub via: Option<pkgpod_engine::RepoInfo>,
}

/// What answers a repository's request, as the dispatch finds it.
#[derive(Clone, Copy)]
pub(crate) enum Handler {
    /// The group serving, whatever the format.
    Group,
    /// The proxy serving, whatever the format.
    Proxy,
    /// The format's protocol, which claims the request.
    Protocol(&'static dyn crate::registry::Serve),
    /// The repository's tree: a file, a listing, an upload, a 405.
    Tree,
}

/// What answers `method` at `rel` in `repo`, and what its route
/// declares to the rights gate, in today's order: a group or a proxy
/// is its serving's whatever the format (but a query its format's
/// protocol answers there, [`crate::registry::Serve::query`]), then a
/// request its format's protocol claims is the protocol's, the rest its
/// tree's.
pub(crate) fn routed(
    registry: &crate::registry::Registry,
    repo: &pkgpod_engine::RepoInfo,
    method: &Method,
    rel: &[String],
) -> (Handler, pkgpod_proto::Route) {
    use pkgpod_proto::{Need, Route};
    // A proxy's or a group's every write writes, whatever the format:
    // the gate refuses each one, read through (see [`read_through`]).
    let read_through = || {
        Route::new(if matches!(*method, Method::GET | Method::HEAD) {
            Need::READ
        } else {
            Need::WRITE
        })
    };
    // A query a proxy's or a group's format answers there as at a
    // hosted repository (`npm audit`'s POSTs): a read, its protocol's.
    if matches!(repo.kind, Kind::Group | Kind::Proxy)
        && let Some(p) = registry
            .serving(&repo.format)
            .filter(|p| p.query(method, rel))
    {
        return (Handler::Protocol(p), p.route(method, rel, repo.kind));
    }
    match repo.kind {
        Kind::Group => (Handler::Group, read_through()),
        Kind::Proxy => (Handler::Proxy, read_through()),
        Kind::Hosted | Kind::Mirror => match registry
            .serving(&repo.format)
            .filter(|p| p.claims(method, rel))
        {
            Some(p) => (Handler::Protocol(p), p.route(method, rel, repo.kind)),
            None => (Handler::Tree, tree_route(repo, method, rel)),
        },
    }
}

/// What a request to a repository's tree declares, in the server's
/// words (the tree's clients read none of a format's): a read needs
/// read; an upload (a PUT, pypi's POST) writes; each takes a leading
/// label, version number or time (a mirror's tree has none, unless it
/// keeps its syncs as versions: `@x` is a name there), so that an upload
/// under one is refused before its body is taken in, as a labelled
/// version is read only and a label not there is not found. Another
/// DELETE or POST is a 405, told only to a caller with a role, as a
/// read's rights are.
fn tree_route(
    repo: &pkgpod_engine::RepoInfo,
    method: &Method,
    rel: &[String],
) -> pkgpod_proto::Route {
    use pkgpod_proto::{Need, Route, route::Words};
    let label = if repo.kind == Kind::Mirror && !repo.versioned_mirror() {
        Label::None
    } else {
        Label::Leading
    };
    let unlabelled = match rel.split_first() {
        Some((first, rest)) if label == Label::Leading && first.starts_with('@') => rest,
        _ => rel,
    };
    let route = match *method {
        Method::PUT => Route::new(Need::WRITE),
        Method::POST if pypi_upload(repo, unlabelled) => Route::new(Need::WRITE),
        Method::POST | Method::DELETE => return Route::new(Need::READ).words(Words::Server),
        _ => Route::new(Need::READ),
    };
    route.label(label).words(Words::Server)
}

/// Whether a POST to `rel` is twine's upload: at a pypi repository's
/// address, or its legacy/.
fn pypi_upload(repo: &pkgpod_engine::RepoInfo, rel: &[String]) -> bool {
    repo.format == "pypi" && (rel.is_empty() || rel == ["legacy"])
}

/// The gate's refusal `why` of a request to `repo` in `words`: the
/// format's ([`crate::registry::Registry::refusals`]) or the server's;
/// a 401's challenge naming `address`, the repository's URL as the
/// request reached it, where the format's names it (pub's).
fn refused(
    app: &App,
    repo: &pkgpod_engine::RepoInfo,
    words: pkgpod_proto::route::Words,
    why: pkgpod_proto::Refusal,
    address: Option<&str>,
) -> Response {
    let r = pkgpod_proto::Refused {
        why,
        repo,
        name: &repo.name,
    };
    let words = words.of(app.registry.refusals(&repo.format));
    match address {
        Some(a) => pkgpod_proto::refuse::refuse_at(words, &r, a),
        None => pkgpod_proto::refuse::refuse(words, &r),
    }
    .map(Body::new)
}

/// A proxy's or a group's 404 of what it has not, to a reader: in its
/// format's words where it has some (npm's JSON, as a hosted npm
/// registry's), else the server's.
pub(crate) fn not_found_in(app: &App, repo: &pkgpod_engine::RepoInfo) -> Response {
    let own = match repo.kind {
        Kind::Group => app
            .registry
            .group_rules(&repo.format)
            .and_then(|r| r.not_found()),
        Kind::Proxy => app
            .registry
            .proxy_rules(&repo.format)
            .and_then(|r| r.not_found()),
        Kind::Hosted | Kind::Mirror => None,
    };
    own.map_or_else(|| status(StatusCode::NOT_FOUND), |r| r.map(Body::new))
}

/// A refusal of a write that proxy or group `repo` reads through, in
/// its format's words, as its gate's.
pub(crate) fn read_through_in(app: &App, repo: &pkgpod_engine::RepoInfo) -> Response {
    refused(
        app,
        repo,
        pkgpod_proto::route::Words::Format,
        pkgpod_proto::Refusal::ReadThrough,
        None,
    )
}

/// What proxy or group `repo`'s format says to a write at `rel` that
/// the gate refuses as read through (`why`), where it says otherwise
/// for that path than its refusals do
/// ([`pkgpod_proto::rules::GroupRules::own_write`]: npm's own
/// endpoints, the hosted registry's 404). Only a caller who logged in
/// and may read it is told so: an anonymous one is asked to log in
/// first, whatever the path.
fn read_through(
    app: &App,
    repo: &pkgpod_engine::RepoInfo,
    rel: &[String],
    why: pkgpod_proto::Refusal,
) -> Option<Response> {
    if why != pkgpod_proto::Refusal::ReadThrough {
        return None;
    }
    let own = match repo.kind {
        Kind::Group => app.registry.group_rules(&repo.format)?.own_write(rel),
        Kind::Proxy => app.registry.proxy_rules(&repo.format)?.own_write(rel),
        Kind::Hosted | Kind::Mirror => None,
    };
    own.map(|r| r.map(Body::new))
}

/// Answers a request to a repository, as the caller's `role` allows
/// (a group's readers read its members with read: see
/// [`group::serve`]): through its route's declaration ([`routed`]). A
/// route that takes a key of its format's own has it read first: its
/// caller asks from then on ([`pkgpod_proto::Credential::ApiKey`]). A
/// route that takes a signed URL lets a caller without a role read
/// what a good one signs ([`crate::registry::Serve::signed`]). A route
/// whose rule takes a leading label has it taken off `rel`, for a
/// caller with a role ([`take_label`]); then the rights gate decides
/// ([`pkgpod_proto::decide`]), and refuses in the route's words (a
/// proxy's or a group's write in its format's own for that path, where
/// it has some: [`read_through`]), the refused request's body read first
/// at every kind of repository ([`drained`]), as for a label not there.
/// A read the gate lets on at a time's address is sent to the number
/// of the version current then ([`to_number`]), whatever the format.
pub(crate) async fn serve_repo(app: Arc<App>, mut at: At, req: Request) -> Response {
    // Lane s (P11a): an address check's request, of a token of this
    // repository's check alone ([`crate::api::addresses`]); any other
    // is answered as its path is.
    if let [dir, token] = &at.rel[..]
        && dir == crate::api::addresses::CHECK_DIR
        && matches!(*req.method(), Method::GET | Method::HEAD)
        && let Some(r) = app.address_checks.answer(at.served.repo.id, token)
    {
        return r;
    }
    let method = req.method().clone();
    let (handler, route) = routed(app.registry, &at.served.repo, &method, &at.rel);
    // A key of the format's own (NuGet's) is who asks from here on, read
    // first: the label is taken and the rule looks with its role. One
    // that is no one's is refused (a failed login, off the async
    // threads); one that is no header text is not read.
    if let Some(pkgpod_proto::Credential::ApiKey(name)) = route.credential
        && let Some(key) = req.headers().get(name).and_then(|v| v.to_str().ok())
    {
        let (app2, key) = (app.clone(), key.trim().to_string());
        let r = at.served.repo.clone();
        let peer = crate::auth::lockout::peer_of(req.extensions());
        let seen =
            crate::auth::lockout::client_addr(&app.auth.trusted_proxies(), peer, req.headers());
        let keyed = pkgpod_proto::client::spawn_blocking(move || {
            let c = app2.auth.token_seen(&key, "serving", &seen)?;
            let role = role(&app2, &c, &r);
            Some((c, role))
        })
        .await;
        let Ok(Some((caller, role))) = keyed else {
            return drained(req, pkgpod_proto::refuse::bad_key().map(Body::new)).await;
        };
        (at.caller, at.role) = (caller, role);
    }
    // A signed URL, checked only for a caller without a role, over the
    // path with its label: a good one is read for the label and the
    // rule alone (the handler is handed the caller's own role).
    let mut role = at.role;
    if role.is_none()
        && route.credential == Some(pkgpod_proto::Credential::Signed)
        && let Handler::Protocol(p) = handler
        && p.signed(
            &app,
            &at.served.repo,
            &at.rel,
            req.uri().query().unwrap_or(""),
        )
    {
        role = Some(Role::Read);
    }
    let mut named = Named::Current;
    if route.label == Label::Leading {
        let segment = at.rel.first().cloned();
        let Some((version, n)) = take_label(&app, &at.served, role, &mut at.rel).await else {
            return drained(req, status(StatusCode::NOT_FOUND)).await;
        };
        (at.version, named) = (version, n);
        at.label = segment.filter(|_| named != Named::Current);
    }
    // A token that writes a files repository only under some paths
    // ([`crate::auth::Fence`]): its PUT there is a write where the URL's
    // path and the link it asks for are under them, else refused before
    // the body is read.
    if method == Method::PUT
        && matches!(handler, Handler::Tree)
        && role.is_some_and(|r| r < Role::Write)
        && at.caller.fence(&at.served.repo.name).is_some()
    {
        let (app2, c, r) = (app.clone(), at.caller.clone(), at.served.repo.clone());
        let fence = pkgpod_proto::client::spawn_blocking(move || app2.fenced_write(&c, &r))
            .await
            .ok()
            .flatten();
        if let Some(f) = fence {
            // The URL is where the file goes (a ?path= that differs is
            // refused).
            let params = query_params(req.uri().query().unwrap_or(""));
            let path = at.rel.join("/");
            let link = crate::api::upload_link(&params);
            match f.check([Some(path.as_str()), link].into_iter().flatten()) {
                Ok(()) => role = Some(Role::Write),
                Err(e) => return drained(req, e.into_response()).await,
            }
        }
    }
    let kind = at.served.repo.kind;
    let gate = route.gate(
        role.map(Into::into),
        at.caller.is_anonymous(),
        kind,
        at.label.is_some(),
    );
    if let Err(why) = pkgpod_proto::decide(&gate) {
        // A 401's challenge may name the repository's address (pub's).
        let address = client_base(at.route.as_ref(), &at.host, &at.base, &req);
        let r = read_through(&app, &at.served.repo, &at.rel, why)
            .unwrap_or_else(|| refused(&app, &at.served.repo, route.words, why, Some(&address)));
        // A write to a group with a deploy member, by a caller who may
        // read the group: relayed there, where it is one.
        if why == pkgpod_proto::Refusal::ReadThrough
            && kind == Kind::Group
            && !pkgpod_engine::group::deploy_setting(&at.served.repo.settings).is_empty()
        {
            return Box::pin(crate::serving::group::from_write(app, at, req, r)).await;
        }
        return drained(req, r).await;
    }
    // A read at a time: at the number of the version current then.
    if named == Named::Time && matches!(method, Method::GET | Method::HEAD) {
        let r = to_number(&at, &req);
        return drained(req, r).await;
    }
    // A repository on a storage found offline, or a group listing one.
    if app.engine.any_offline() {
        let (app2, r) = (app.clone(), at.served.repo.clone());
        let off =
            pkgpod_proto::client::spawn_blocking(move || crate::api::storages::offline(&app2, &r))
                .await
                .unwrap_or(true);
        if off {
            return drained(req, crate::api::storages::unavailable()).await;
        }
    }
    // Lane s (P11a): its setup.sh, made of it where its tree holds none
    // ([`setup`]).
    if matches!(method, Method::GET | Method::HEAD)
        && at.label.is_none()
        && at.rel.len() == 1
        && at.rel[0] == "setup.sh"
        && matches!(at.served.repo.format.as_str(), "deb" | "rpm" | "apk")
    {
        let (app2, r, v) = (app.clone(), at.served.repo.clone(), at.version.clone());
        let base = labelled_base(&at, &req);
        let made = pkgpod_proto::client::spawn_blocking(move || {
            setup::script(&app2, &r, v.as_ref(), &base)
        })
        .await
        .ok()
        .flatten();
        if let Some(text) = made {
            return drained(req, setup::answer(text, method == Method::HEAD)).await;
        }
    }
    // Lane s (P11a): a dry run is told what it would get, 200; only a
    // PUT of a file to the tree takes one, never a format's own write,
    // which would be made.
    let dry = route.need.writes() && crate::api::dry_run::asked(req.uri().query());
    if dry && !(matches!(handler, Handler::Tree) && req.method() == Method::PUT) {
        let e = Error::Invalid(
            "dry_run: only a PUT of a file to the repository's address, or an upload to the API, \
             is run dry; this write would be made"
                .into(),
        );
        return drained(req, e.into_response()).await;
    }
    // New bytes to a repository whose disk, or the data directory's, is
    // too full: a write that sends a body (an upload, a publish) is
    // refused before it is read; one without (a delete, a yank), or
    // whose route adds no bytes (`npm unpublish`, `gem yank`), goes on.
    if route.need.writes()
        && route.adds_bytes
        && !axum::body::HttpBody::is_end_stream(req.body())
        && let Err(e) = app.disk.takes(&at.served.repo.storage)
    {
        if dry {
            let r = &at.served.repo;
            let v = crate::api::dry_run::refused(&r.name, &r.format, &e);
            return drained(req, axum::Json(v).into_response()).await;
        }
        return drained(req, full(&e, false)).await;
    }
    // Lane d (P10b): new bytes past the repository's quota, where it
    // refuses: refused before the body as its last measure and the
    // bytes the request says it sends tell; a refusal at commit is
    // told in the server's words.
    let quota = route.need.writes()
        && route.adds_bytes
        && at.served.repo.kind == Kind::Hosted
        && pkgpod_engine::quota::refuses(&at.served.repo);
    // Lane c (P10e): answered as the format's client shows it, at the
    // address it reached.
    let quota_of = quota.then(|| {
        let r = at.served.repo.clone();
        (r, labelled_base(&at, &req), at.caller.name().to_string())
    });
    let words = route.words;
    if let Some((r, address, _)) = quota_of
        .as_ref()
        .filter(|_| !axum::body::HttpBody::is_end_stream(req.body()) && !dry)
    {
        let (app2, r2) = (app.clone(), r.clone());
        let adding = content_length(req.headers());
        let refused = pkgpod_proto::client::spawn_blocking(move || {
            crate::ops::quota::room(&app2, &r2, adding).err()
        })
        .await
        .ok()
        .flatten();
        if let Some(e) = refused {
            let no = crate::ops::quota::answer_at(&app, r, words, &e.told(), address);
            return drained(req, no).await;
        }
    }
    let r = match handler {
        Handler::Group => Box::pin(crate::serving::group::serve(app.clone(), at, req)).await,
        Handler::Proxy => crate::serving::proxy::serve(app.clone(), at, req).await,
        Handler::Protocol(p) => p.serve(app.clone(), at, req).await,
        Handler::Tree => tree(app.clone(), at, req).await,
    };
    match quota_of {
        Some((repo, address, who)) => {
            crate::ops::quota::rewrite(&app, (repo.id, &repo.name), &who, r, |said| {
                crate::ops::quota::answer_at(&app, &repo, words, said, &address)
            })
        }
        None => r,
    }
}

/// The bytes a request says it sends (Content-Length), 0 where it does
/// not say.
pub(crate) fn content_length(h: &axum::http::HeaderMap) -> u64 {
    h.get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0)
}

/// A request to a repository's tree, which its route's rights let on:
/// a read (from the version its label named), an upload, or a 405.
async fn tree(app: Arc<App>, at: At, req: Request) -> Response {
    let method = req.method().clone();
    if method == Method::DELETE {
        return drained(req, status(StatusCode::METHOD_NOT_ALLOWED)).await;
    }
    if method == Method::POST {
        if !pypi_upload(&at.served.repo, &at.rel) {
            return drained(req, status(StatusCode::METHOD_NOT_ALLOWED)).await;
        }
        let w = crate::protocols::writer(&app, &at.served.repo, &at.caller, at.via.as_ref());
        let req = req.map(pkgpod_proto::body::boxed);
        return crate::protocols::pypi::upload(app, w, req)
            .await
            .map(axum::body::Body::new);
    }
    if method == Method::PUT {
        return put(app, at.served.repo, at.rel, at.caller, at.via, req).await;
    }
    let snapshot = at.label.is_some();
    get(
        &app,
        at.served,
        at.version,
        snapshot,
        at.rel,
        &at.raw_path,
        req,
    )
    .await
}

/// A read of a repository's tree: a mirror's received tree, or
/// `version` of another's (none: nothing to read), at a snapshot
/// address (`snapshot`: a label's, a number's) or the current one. A
/// versioned mirror's snapshot address reads its version from the
/// store, its links followed (they name paths of its tree, whatever
/// its format), counted as its tree's files are.
async fn get(
    app: &Arc<App>,
    s: crate::Served,
    version: Option<pkgpod_engine::Version>,
    snapshot: bool,
    rel: Vec<String>,
    raw_path: &str,
    req: Request,
) -> Response {
    let head = req.method() == Method::HEAD;
    let query = req.uri().query().unwrap_or("").to_string();
    let dir_url = raw_path.ends_with('/');
    let mirror = s.repo.kind == Kind::Mirror;
    let plain = app.registry.tree(&s.repo.format).plain;
    if mirror && !snapshot {
        if let Some(h) = app.registry.tree_hooks(&s.repo.format)
            && let Some(r) = h
                .mirror_file(
                    app,
                    &s.repo,
                    &rel,
                    head,
                    req.headers()
                        .get(header::IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok())
                        .map(String::from),
                )
                .await
        {
            return r;
        }
        let counts = crate::serving::stats::counts(req.method(), req.headers());
        let r = serve_mirror(s.repo.tree_dir(), &rel, raw_path, &s.repo.format, req).await;
        if !raw_path.ends_with('/') {
            app.stats.mirrored(counts, &r, &s.repo, &rel.join("/"));
        }
        return r;
    }
    let Some(version) = version else {
        return status(StatusCode::NOT_FOUND);
    };
    let hooks = app.registry.tree_hooks(&s.repo.format);
    if let Some(h) = hooks
        && let Some(r) = h.redirect(&rel, raw_path)
    {
        return r;
    }
    if snapshot
        && let Some(h) = hooks
        && let Some(r) = h
            .snapshot_file(app, &s.repo, &version, &rel, head, inm_of(req.headers()))
            .await
    {
        return r;
    }
    let rel_s = rel.join("/");
    // A file's versions, asked for by the query (a files repository's).
    let files = history::applies(app, &s.repo);
    if files && let Some(ask) = history::asks(&query) {
        return history::asked(app, &s.repo, &rel_s, ask, req).await;
    }
    let links = plain || mirror;
    let followed = if links {
        resolve_links(app.engine.objects(), &version.served(), &rel_s)
    } else {
        app.engine.objects().resolve(&version.served(), &rel_s)
    };
    let entry = match followed {
        Ok(Some(e)) => e,
        Ok(None) if hooks.is_some_and(|h| h.kept_from_earlier(&rel_s)) => {
            match from_earlier(app, &s.repo, version.seq, &rel_s).await {
                Some(e) => e,
                None => return status(StatusCode::NOT_FOUND),
            }
        }
        // An address of a version, a sum (a files repository's).
        Ok(None) if files => {
            return history::missing(app, &s.repo, &version, &rel_s, req).await;
        }
        Ok(None) => return status(StatusCode::NOT_FOUND),
        Err(e) => return Error::from(e).into_response(),
    };
    match entry {
        Entry::Dir { id } => {
            if !dir_url {
                return Redirect::permanent(&format!("{raw_path}/")).into_response();
            }
            let t = match app.engine.objects().get(&id) {
                Ok(t) => t,
                Err(e) => return Error::from(e).into_response(),
            };
            if let Some(h) = hooks {
                let accept = accept_of(req.headers());
                let inm = inm_of(req.headers());
                if let Some(r) = h.dir_page(&s.repo, &t, accept, inm, head).await {
                    // A page of a file of the tree (pypi's index, its
                    // ETag the file's sha256), redacted: refused.
                    let sha = r
                        .headers()
                        .get(header::ETAG)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.trim_matches('"').parse::<Digest>().ok());
                    if let Some(d) = sha
                        && let Some(no) =
                            withheld::refusal_of(app, &s.repo, "", Some(d), None).await
                    {
                        return no;
                    }
                    return r;
                }
            }
            let entries = t
                .iter()
                .filter_map(|(name, e)| match e {
                    Entry::Dir { .. } => Some(ListEntry {
                        name: name.clone(),
                        dir: true,
                        size: Some(0),
                        modified: None,
                    }),
                    Entry::Blob { size, meta, .. } => Some(ListEntry {
                        name: name.clone(),
                        dir: false,
                        size: Some(*size),
                        modified: meta.get("mtime").and_then(Value::as_i64).map(|t| {
                            std::time::UNIX_EPOCH + std::time::Duration::from_secs(t.max(0) as u64)
                        }),
                    }),
                    // A files link (a mirror's), as what it points at.
                    Entry::Ref { target } if links => {
                        match resolve_links(app.engine.objects(), &version.served(), target) {
                            Ok(Some(Entry::Dir { .. })) => Some(ListEntry {
                                name: name.clone(),
                                dir: true,
                                size: Some(0),
                                modified: None,
                            }),
                            Ok(Some(Entry::Blob { size, meta, .. })) => Some(ListEntry {
                                name: name.clone(),
                                dir: false,
                                size: Some(size),
                                modified: meta.get("mtime").and_then(Value::as_i64).map(|t| {
                                    std::time::UNIX_EPOCH
                                        + std::time::Duration::from_secs(t.max(0) as u64)
                                }),
                            }),
                            _ => None,
                        }
                    }
                    _ => None,
                })
                .collect();
            let notes = tree_notes(&s.repo, &t).await;
            // Files with versions link their page; their metadata.
            let files_notes = if files {
                history::notes(app, &s.repo, &rel_s, &t).await
            } else {
                Default::default()
            };
            // A browser's visit of a public repository's address, to
            // the console's page for it where the server says so.
            let console = match mirror || snapshot {
                true => None,
                false => {
                    console_page(app, &s, &version, &rel, raw_path, &query, req.method()).await
                }
            };
            if let Some(to) = &console
                && wants_html(req.headers())
            {
                return (
                    StatusCode::FOUND,
                    [(header::LOCATION, to.as_str()), (header::VARY, "Accept")],
                )
                    .into_response();
            }
            // A mirror's version is listed as its tree is: no page.
            let root = if mirror {
                None
            } else {
                crate::console::root_of(app, &s, &version, &rel, raw_path, &query, req.headers())
                    .await
            };
            let mut r = listing_root(raw_path, entries, &query, head, &notes, &files_notes, root);
            if console.is_some() {
                r.headers_mut()
                    .append(header::VARY, HeaderValue::from_static("Accept"));
            }
            r
        }
        Entry::Blob {
            sha256,
            size: blob_size,
            meta,
        } => {
            let mtime = meta.get("mtime").and_then(Value::as_i64);
            // The ETag a format's clients check a file against, if it
            // gives one (bundler before 2.5: a compact index file's MD5).
            let etag = match meta
                .get("etag")
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric()))
            {
                Some(t) => format!("\"{t}\""),
                None => format!("\"{}\"", sha256.hex()),
            };
            // Redacted, or of a version quarantined (an older version's
            // file too: as the format reads its entry).
            if !mirror
                && let Some(no) = withheld::refusal_of(
                    app,
                    &s.repo,
                    &rel_s,
                    Some(sha256),
                    Some(Entry::Blob {
                        sha256,
                        size: blob_size,
                        meta: meta.clone(),
                    }),
                )
                .await
            {
                return no;
            }
            let counts = crate::serving::stats::counts(req.method(), req.headers());
            let file = s.repo.store().path(&sha256);
            let class = tree_class(&s.repo.format, &rel_s, true);
            let mut r = serve_tagged(&file, &etag, &rel_s, mtime, class, req).await;
            if files {
                history::file_headers(&mut r, &rel_s, &meta);
            }
            if mirror {
                app.stats.mirrored(counts, &r, &s.repo, &rel_s);
            } else {
                app.stats
                    .file(app, counts, &r, &s.repo, &rel_s, Some(&sha256));
            }
            r
        }
        _ => status(StatusCode::NOT_FOUND),
    }
}

/// The file at `rel` (one its format keeps from earlier versions:
/// [`crate::registry::TreeHooks::kept_from_earlier`]) in a version of
/// `repo` before `seq` that is kept now, found through the record of
/// the paths each version held ([`pkgpod_engine::Engine::held_before`]):
/// a client read the index of one of them, a moment ago or long
/// before, and asks for what it lists. Only the
/// line the version asked for came by (the current one's, or the one a
/// label or a version number in the address names), never a later
/// version's.
async fn from_earlier(
    app: &Arc<App>,
    repo: &pkgpod_engine::RepoInfo,
    seq: i64,
    rel: &str,
) -> Option<Entry> {
    let (app, repo, rel) = (app.clone(), repo.clone(), rel.to_string());
    pkgpod_proto::client::spawn_blocking(move || app.engine.held_before(&repo, &rel, seq))
        .await
        .ok()?
        .ok()
        .flatten()
}

/// Content types by file name, for the names of the served tree (blob
/// files in the store have none): the formats' own (any format's, as
/// one table answers for every tree, the first that knows the name),
/// then `shared_content_type`.
pub fn content_type(name: &str) -> &'static str {
    crate::registry::get()
        .rows()
        .iter()
        .find_map(|r| r.tree.content_type.and_then(|f| f(name)))
        .unwrap_or_else(|| shared_content_type(name))
}

/// The content types of every tree's names, after the formats' own.
fn shared_content_type(name: &str) -> &'static str {
    let base = name.rsplit('/').next().unwrap_or(name);
    match base.rsplit_once('.').map(|(_, e)| e) {
        _ if base == "key.asc" => "application/pgp-keys",
        Some("gpg" | "asc") => "application/pgp-signature",
        Some("gz" | "tgz") => "application/gzip",
        Some("xz") => "application/x-xz",
        Some("zst") => "application/zstd",
        Some("bz2") => "application/x-bzip2",
        Some("json") => "application/json",
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("txt" | "md" | "sha256" | "sha512" | "sum") => "text/plain; charset=utf-8",
        Some("iso" | "img") => "application/octet-stream",
        Some("tar") => "application/x-tar",
        Some("zip") => "application/zip",
        _ if base.contains("SUMS") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// The Cache-Control rows of every tree, after its format's own:
/// checksum files are revalidated, the rest kept for an hour.
const SHARED_CACHE: [(&str, &str); 5] = [
    ("**/*SUMS*", "no-cache"),
    ("**/*.sha256", "no-cache"),
    ("**/*.sha512", "no-cache"),
    // The key deb, rpm and arch clients trust, put in each version:
    // revalidated as their indexes are.
    ("key.asc", "no-cache"),
    ("**", "public, max-age=3600"),
];

/// The Cache-Control rows of format `format`'s trees: its own (its
/// [`TreeRules`](pkgpod_proto::tree::TreeRules)), then [`SHARED_CACHE`];
/// the first that matches answers. No other format's: a files or an apk
/// tree's `dists/` is not deb's.
pub(crate) fn cache_rows(
    registry: &crate::registry::Registry,
    format: &str,
) -> Vec<(&'static str, &'static str)> {
    registry
        .tree(format)
        .cache
        .iter()
        .copied()
        .chain(SHARED_CACHE)
        .collect()
}

/// A tree's rows compiled: each pattern, and for "**/x" also "x" (which
/// matches at the top).
type Rows = Vec<(Vec<glob::Pattern>, &'static str)>;

/// [`cache_rows`] of every format, compiled once; and of a format the
/// registry does not know ([`SHARED_CACHE`] alone).
static CACHE_RULES: LazyLock<(std::collections::HashMap<String, Rows>, Rows)> =
    LazyLock::new(|| {
        let compile = |rows: Vec<(&'static str, &'static str)>| -> Rows {
            rows.iter()
                .map(|(p, v)| {
                    let pats = std::iter::once(*p)
                        .chain(p.strip_prefix("**/"))
                        .filter_map(|p| glob::Pattern::new(p).ok())
                        .collect();
                    (pats, *v)
                })
                .collect()
        };
        let reg = crate::registry::get();
        let each = reg
            .rows()
            .iter()
            .map(|r| {
                let id = r.format.id();
                (id.to_string(), compile(cache_rows(reg, id)))
            })
            .collect();
        (each, compile(SHARED_CACHE.to_vec()))
    });

/// The Cache-Control the rows of `format`'s trees give the file at
/// `rel` (`cache_rows`).
pub fn tree_rule(format: &str, rel: &str) -> &'static str {
    let opts = glob::MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: false,
    };
    let rel = rel.trim_start_matches('/');
    let (each, shared) = &*CACHE_RULES;
    for (pats, v) in each.get(format).unwrap_or(shared) {
        if pats.iter().any(|g| g.matches_with(rel, opts)) {
            return v;
        }
    }
    "public, max-age=3600"
}

/// The cache class of the file at `rel` of a tree of `format`, a stored
/// version's (`stored`) or a mirror's received tree: what its format
/// says is named by its content is kept ([`Class::Content`]: deb's
/// by-hash files, rpm's `<sha256>-*` repodata), in either; any other
/// file of a stored version is revalidated ([`Class::Stored`]), as a
/// replace, a removal and a new upload, or a rollback put other content
/// at its name; a mirror's is kept as its format's rows say
/// ([`tree_rule`]), or revalidated as a stored file is where its format
/// has no rows. A plain tree's (a files repository's) path may get
/// other content any time: always revalidated.
pub(crate) fn tree_class(format: &str, rel: &str, stored: bool) -> Class {
    let rules = crate::registry::get().tree(format);
    let rel = rel.trim_start_matches('/');
    if rules.plain {
        Class::Stored
    } else if rules.content_named.is_some_and(|f| f(rel)) {
        Class::Content
    } else if stored || rules.cache.is_empty() {
        Class::Stored
    } else {
        Class::Tree(tree_rule(format, rel))
    }
}

/// The cache class of what a proxy of `format` keeps named `name`:
/// metadata (`meta`) revalidated, a file as its format's rows say for
/// its name; but every file of a plain tree's format (a files proxy's)
/// is revalidated as metadata is, as the upstream may put other content
/// at any path.
pub(crate) fn upstream_class(format: &str, name: &str, meta: bool) -> Class {
    Class::Upstream {
        meta: meta || crate::registry::get().tree(format).plain,
        file: tree_rule(format, name),
    }
}

/// [`serve_blob`] for a file of a repository's stored version (a
/// [`Class::Stored`] answer, whose file a format serves at a name),
/// counted as a download when it is one (`path`: where its catalog row
/// would be, if it is known).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_counted(
    app: &App,
    repo: &pkgpod_engine::RepoInfo,
    path: &str,
    file: &std::path::Path,
    sha: &Digest,
    rel: &str,
    mtime: Option<i64>,
    req: Request,
) -> Response {
    // Redacted, or of a version quarantined: refused at every address.
    if let Some(no) = withheld::refusal_in_place(app, repo, path, Some(sha)) {
        return drained(req, no).await;
    }
    let counts = crate::serving::stats::counts(req.method(), req.headers());
    let etag = format!("\"{}\"", sha.hex());
    let r = serve_tagged(file, &etag, rel, mtime, Class::Stored, req).await;
    app.stats.file(app, counts, &r, repo, path, Some(sha));
    r
}

/// A blob of the content store, named `rel` to the client, kept as
/// [`SHARED_CACHE`] says for that name, or revalidated if `files`.
/// `mtime` (the entry's, unix seconds) is its Last-Modified, not the
/// store file's, which a re-upload touches.
pub(crate) async fn serve_blob(
    file: &std::path::Path,
    sha: &Digest,
    rel: &str,
    mtime: Option<i64>,
    files: bool,
    req: Request,
) -> Response {
    let class = if files {
        Class::Stored
    } else {
        Class::Tree(tree_rule("", rel))
    };
    serve_kept(file, sha, rel, mtime, class, req).await
}

/// [`serve_blob`] as an answer of `class`.
pub(crate) async fn serve_kept(
    file: &std::path::Path,
    sha: &Digest,
    rel: &str,
    mtime: Option<i64>,
    class: Class,
    req: Request,
) -> Response {
    let etag = format!("\"{}\"", sha.hex());
    serve_tagged(file, &etag, rel, mtime, class, req).await
}

/// [`serve_counted`] without counting it (the console's download), as
/// an answer of `class`.
pub(crate) async fn serve_stored(
    file: &std::path::Path,
    sha: &Digest,
    rel: &str,
    class: Class,
    req: Request,
) -> Response {
    let etag = format!("\"{}\"", sha.hex());
    serve_tagged(file, &etag, rel, None, class, req).await
}

/// What a request's conditions answer of a file of strong ETag `etag`
/// (quoted) last modified at `modified`, in RFC 9110's order (13.2.2):
/// 412 when If-Match names neither it nor `*` (or, without If-Match,
/// If-Unmodified-Since is before the time); 304 when If-None-Match
/// names it, weakly too (or, without If-None-Match, If-Modified-Since
/// is not before the time). None: the file is answered.
fn precondition(
    h: &HeaderMap,
    etag: &str,
    modified: Option<std::time::SystemTime>,
) -> Option<StatusCode> {
    let date = |n: header::HeaderName| {
        h.get(n)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| httpdate::parse_http_date(v).ok())
    };
    let failed = match list_of(h, header::IF_MATCH) {
        Some(v) => !v.split(',').map(str::trim).any(|t| t == "*" || t == etag),
        None => modified
            .zip(date(header::IF_UNMODIFIED_SINCE))
            .is_some_and(|(m, since)| m > since),
    };
    if failed {
        return Some(StatusCode::PRECONDITION_FAILED);
    }
    let fresh = match list_of(h, header::IF_NONE_MATCH) {
        Some(v) => inm_matches(&v, etag),
        None => modified
            .zip(date(header::IF_MODIFIED_SINCE))
            .is_some_and(|(m, since)| m <= since),
    };
    fresh.then_some(StatusCode::NOT_MODIFIED)
}

/// A 304 of a file of `class`, `etag` and `modified`: with the
/// Cache-Control the 200 would have (a cache takes the 304's in place
/// of what it kept, so one that kept the file for an hour under an
/// older rule learns it is now revalidated). No body, so none of a
/// body's headers either.
fn not_modified(
    class: Class,
    etag: Option<&str>,
    modified: Option<std::time::SystemTime>,
) -> Response {
    let mut r = StatusCode::NOT_MODIFIED.into_response();
    cache::set(r.headers_mut(), class, StatusCode::NOT_MODIFIED);
    if let Some(v) = etag.and_then(|e| HeaderValue::from_str(e).ok()) {
        r.headers_mut().insert(header::ETAG, v);
    }
    if let Some(m) = modified
        && let Ok(v) = HeaderValue::from_str(&httpdate::fmt_http_date(m))
    {
        r.headers_mut().insert(header::LAST_MODIFIED, v);
    }
    r
}

/// The request's conditions taken off, once answered by our validators
/// (the file services would weigh them against their own).
fn unconditional(h: &mut HeaderMap) {
    for n in [
        header::IF_MATCH,
        header::IF_NONE_MATCH,
        header::IF_MODIFIED_SINCE,
        header::IF_UNMODIFIED_SINCE,
    ] {
        h.remove(n);
    }
}

/// Whether Range value `v` asks one span of bytes (`bytes=0-99`,
/// `bytes=100-`, `bytes=-100`), which the file services answer (206, or
/// 416 past the end).
fn one_range(v: &str) -> bool {
    let Some((a, b)) = v.strip_prefix("bytes=").and_then(|r| r.split_once('-')) else {
        return false;
    };
    let num = |s: &str| {
        !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
    };
    (num(a) && (b.is_empty() || num(b))) || (a.is_empty() && num(b))
}

/// Takes off a Range that is not [`one_range`] (several spans, another
/// unit, not a range), as RFC 9110 lets a server ignore one (14.2): the
/// whole file is answered, not a 416.
fn one_range_only(h: &mut HeaderMap) {
    let other = h
        .get(header::RANGE)
        .is_some_and(|v| !v.to_str().is_ok_and(one_range));
    if other {
        h.remove(header::RANGE);
    }
}

/// [`serve_blob`] with its ETag given (quoted), as an answer of `class`.
/// Whatever was uploaded (an HTML page in a source package, say) is
/// served sandboxed: anyone with write access may have put it there.
async fn serve_tagged(
    file: &std::path::Path,
    etag: &str,
    rel: &str,
    mtime: Option<i64>,
    class: Class,
    mut req: Request,
) -> Response {
    // Within what an HTTP date can say, for a time stored before that
    // was checked: a later one panics where it is formatted.
    let modified = mtime.map(|t| {
        std::time::UNIX_EPOCH
            + std::time::Duration::from_secs(t.clamp(0, pkgpod_files::MAX_MTIME) as u64)
    });
    match precondition(req.headers(), etag, modified) {
        Some(StatusCode::NOT_MODIFIED) => {
            return not_modified(class, Some(etag), modified);
        }
        Some(st) => return status(st),
        None => {}
    }
    // ServeFile would compare against the store file's ETag and time,
    // which are not the entry's: answered above by ours. Without an
    // entry time (generated indexes, content-addressed files) a time to
    // the second cannot tell two contents of one second apart (an index
    // regenerated just after a client's fetch would be "not modified"
    // to it), so revalidation goes by the ETag alone.
    unconditional(req.headers_mut());
    // If-Range against our validators (ServeFile knows neither our ETag
    // nor the entry's time): a range only of the same content, else the
    // whole file, so a resumed download never splices two versions.
    if let Some(cond) = req
        .headers_mut()
        .remove(header::IF_RANGE)
        .and_then(|v| v.to_str().ok().map(str::to_string))
    {
        let cond = cond.trim();
        // Only our ETag: a date cannot tell apart two contents put in
        // the same second, so a date gets the whole file.
        let same = cond == etag;
        if !same {
            req.headers_mut().remove(header::RANGE);
        }
    }
    one_range_only(req.headers_mut());
    // From its storage's read cache when that holds it (the answer is
    // the same: the validators and the type are set below).
    let mut r = crate::ops::cache::serve_file(file, req).await;
    if r.status() == StatusCode::NOT_FOUND {
        // A tree names it, but the store has no such file: lost (a disk
        // missing, a damaged store), not a path that never was; and not
        // an answer to keep.
        tracing::error!("{rel}: {} is missing from the store", file.display());
        let mut r = status(StatusCode::INTERNAL_SERVER_ERROR);
        cache::lost(r.headers_mut());
        return r;
    }
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type(rel)),
    );
    cache::set(h, class, StatusCode::OK);
    if let Ok(v) = HeaderValue::from_str(etag) {
        h.insert(header::ETAG, v);
    }
    match modified {
        Some(m) => {
            if let Ok(v) = HeaderValue::from_str(&httpdate::fmt_http_date(m)) {
                h.insert(header::LAST_MODIFIED, v);
            }
        }
        // The store file's time is not the content's.
        None => {
            h.remove(header::LAST_MODIFIED);
        }
    }
    // Whatever was uploaded (an HTML page in a source package, say) is
    // never run in the server's origin.
    sandbox(h);
    r
}

/// Content anyone with write access put there (or an upstream did): not
/// run in the origin of the console or of other repositories.
pub(crate) fn sandbox(h: &mut HeaderMap) {
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
}

/// `p` if, with its links followed, it is inside `tree` (a received
/// tree may hold links; none may lead out of it).
pub(crate) fn inside(tree: &std::path::Path, p: &std::path::Path) -> Option<PathBuf> {
    let root = std::fs::canonicalize(tree).ok()?;
    let real = std::fs::canonicalize(p).ok()?;
    real.starts_with(&root).then_some(real)
}

/// Whether `name` in a mirror's received tree is kept from readers: what
/// the engines write there for themselves (partial downloads, rsync's
/// temporary files) in every tree, and dot-files but in a files mirror's
/// (`files`), which serves them (`.treeinfo`).
pub(crate) fn mirror_hidden(files: bool, name: &str) -> bool {
    pkgpod_files::engine_name(name) || (!files && name.starts_with('.'))
}

/// A mirror's received tree, of format `format`; what [`mirror_hidden`]
/// names is not served. Its files are kept as [`tree_class`] says.
async fn serve_mirror(
    tree: PathBuf,
    rel: &[String],
    raw_path: &str,
    format: &str,
    mut req: Request,
) -> Response {
    let files = crate::registry::get().tree(format).plain;
    let rel_s = rel.join("/");
    let full = tree.join(&rel_s);
    let head = req.method() == Method::HEAD;
    let query = req.uri().query().unwrap_or("").to_string();
    let hidden = move |name: &str| mirror_hidden(files, name);
    if rel.iter().any(|s| hidden(s)) {
        return status(StatusCode::NOT_FOUND);
    }
    let (tree2, full2) = (tree.clone(), full.clone());
    // Where it is, its links resolved, and what it is: a file its
    // storage's read cache may hold.
    let found = pkgpod_proto::client::spawn_blocking(move || {
        let real = inside(&tree2, &full2)?;
        let meta = std::fs::metadata(&real).ok();
        Some((real, meta))
    })
    .await
    .ok()
    .flatten();
    let Some((real, meta)) = found else {
        return status(StatusCode::NOT_FOUND);
    };
    if full.is_dir() {
        if !raw_path.ends_with('/') {
            return Redirect::permanent(&format!("{raw_path}/")).into_response();
        }
        let (tree2, full2) = (tree.clone(), full.clone());
        let read = pkgpod_proto::client::spawn_blocking(move || {
            let entries = fs_entries(&tree2, &full2, hidden)?;
            // A HEAD's too: its length is the GET's.
            let notes = if files {
                fs_notes(&tree2, &full2)
            } else {
                Default::default()
            };
            Ok((entries, notes))
        })
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e)));
        return match read {
            Ok((entries, notes)) => listing(raw_path, entries, &query, head, &notes, None),
            // Gone since it was looked at (a sync replacing it): as a
            // directory that is not there.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => status(StatusCode::NOT_FOUND),
            // Not an empty directory: an error, the operator's to see
            // (the answer names no path of the server's).
            Err(e) => {
                tracing::warn!("{}: could not be read: {e}", full.display());
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "this directory of the mirror could not be read\n",
                )
                    .into_response()
            }
        };
    }
    let uri: Uri = match format!(
        "/{}",
        rel.iter()
            .map(|s| percent_encode(s))
            .collect::<Vec<_>>()
            .join("/")
    )
    .parse()
    {
        Ok(u) => u,
        Err(_) => return status(StatusCode::BAD_REQUEST),
    };
    *req.uri_mut() = uri;
    // A time out of what an HTTP date can say (before 1970, after the
    // year 9999: rsync keeps an upstream's) is served as the nearest one
    // it can, as are other times out of it: it tells the file's contents
    // apart no more than its size does, so such a file has no validator.
    // No ETag, If-None-Match and If-Modified-Since are not weighed (no
    // 304), and a range is sent only without If-Range.
    let timeless = meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .is_some_and(|t| http_time(t) != t);
    if timeless {
        for n in [
            header::IF_NONE_MATCH,
            header::IF_MODIFIED_SINCE,
            header::IF_UNMODIFIED_SINCE,
        ] {
            req.headers_mut().remove(n);
        }
    }
    // ServeDir answers a Range without looking at If-Range, so a
    // download resumed after a sync replaced the file got the new file's
    // tail after the old one's start. A range only of the same file, else
    // the whole file: If-Range naming the ETag ServeDir gives it, or its
    // Last-Modified (apt resumes with the date it was given; a mirror's
    // files keep their upstream's times, and ServeDir answers
    // If-Modified-Since to the same second).
    if let Some(cond) = req
        .headers_mut()
        .remove(header::IF_RANGE)
        .and_then(|v| v.to_str().ok().map(str::to_string))
    {
        let cond = cond.trim();
        let now = meta
            .as_ref()
            .and_then(|m| Some((m.len(), m.modified().ok()?)))
            .filter(|_| !timeless);
        let same = now.is_some_and(|(len, t)| {
            let etag = t
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| format!("\"{:x}.{:08x}-{:x}\"", d.as_secs(), d.subsec_nanos(), len));
            etag.as_deref() == Some(cond)
                || httpdate::parse_http_date(cond)
                    .is_ok_and(|d| httpdate::fmt_http_date(d) == httpdate::fmt_http_date(t))
        });
        if !same {
            req.headers_mut().remove(header::RANGE);
        }
    }
    one_range_only(req.headers_mut());
    // A file its storage's read cache holds is read from its copy, the
    // storage file's metadata given (its ETag, Last-Modified, length).
    let get = req.method() == Method::GET;
    let swap = meta.and_then(|meta| {
        let read = crate::ops::cache::tree(&real, &meta)?;
        Some(Arc::new(Swap {
            path: full.clone(),
            meta,
            read,
            used: std::sync::atomic::AtomicBool::new(false),
        }))
    });
    let mirror = tree.display().to_string();
    let mut r = match ServeDir::with_backend(tree, MirrorFs(swap.clone()))
        .with_buf_chunk_size(256 << 10)
        .append_index_html_on_directories(false)
        .oneshot(req)
        .await
    {
        Ok(r) => r.map(Body::new),
        Err(_) => return status(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let mut read = real;
    let mut copy = None;
    if let Some(s) = &swap {
        let from_copy = s.used.load(std::sync::atomic::Ordering::Relaxed);
        s.read
            .answered(get, r.status(), from_copy, Some(s.meta.len()));
        if from_copy && let Some(c) = s.read.hit() {
            read = c.to_path_buf();
            copy = Some(s.read.clone());
        }
    }
    if timeless {
        r.headers_mut().remove(header::ETAG);
    }
    // A 304 too, as serve_tagged's: a cache takes its Cache-Control in
    // place of what it kept.
    if r.status().is_success() || r.status() == StatusCode::NOT_MODIFIED {
        let st = r.status();
        cache::set(r.headers_mut(), tree_class(format, &rel_s, false), st);
    }
    if r.status().is_success() {
        // The types a hosted repository gives these names: ServeDir
        // guesses by extension alone (InRelease and .deb as octet-stream,
        // .rpm as audio). A files mirror keeps its guess where the table
        // has none, for the images and documents such trees hold.
        let ty = content_type(&rel_s);
        if !files || ty != "application/octet-stream" {
            r.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(ty));
        }
    }
    sandbox(r.headers_mut());
    // Where its answer ends before its end, the log says so once, as
    // for a kept blob: a copy that fails is dropped then; the copy's
    // bytes are counted as they are sent.
    if get {
        r = crate::ops::cache::watch_answer(r, format!("GET {raw_path}"), read, copy, mirror);
    }
    r
}

/// The file system as [`serve_mirror`] reads it: a file's time within
/// what an HTTP date can say. rsync keeps an upstream's times, from
/// before 1970 too, and ServeDir's Last-Modified panics on one out of
/// that range (the connection dropped, on every GET and HEAD of it).
/// The file a read cache may hold is opened from its copy when there is
/// one ([`Swap`]).
#[derive(Clone)]
struct MirrorFs(Option<Arc<Swap>>);

/// The file asked for, at `path`, as its storage's read cache has it:
/// opened from its copy (of the same size; another is dropped) with the
/// storage file's metadata, `used` then. The answer read from the copy
/// counts its bytes and drops it where it does not read
/// ([`crate::ops::cache::watch_answer`]).
struct Swap {
    path: PathBuf,
    meta: std::fs::Metadata,
    read: crate::ops::cache::Read,
    used: std::sync::atomic::AtomicBool,
}

struct MirrorMeta(std::fs::Metadata);

struct MirrorFile {
    file: tokio::fs::File,
    /// The storage file's, for a copy.
    from: Option<Arc<Swap>>,
}

/// `t` from 1970 to the end of the year 9999; to the nanosecond within,
/// as ServeDir's ETag has it.
fn http_time(t: std::time::SystemTime) -> std::time::SystemTime {
    let max =
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(pkgpod_files::MAX_MTIME as u64);
    t.clamp(std::time::UNIX_EPOCH, max)
}

impl tower_http::services::fs::Metadata for MirrorMeta {
    fn is_dir(&self) -> bool {
        self.0.is_dir()
    }

    fn modified(&self) -> std::io::Result<std::time::SystemTime> {
        self.0.modified().map(http_time)
    }

    fn len(&self) -> u64 {
        self.0.len()
    }
}

impl tokio::io::AsyncRead for MirrorFile {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.file).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncSeek for MirrorFile {
    fn start_seek(
        mut self: std::pin::Pin<&mut Self>,
        position: std::io::SeekFrom,
    ) -> std::io::Result<()> {
        std::pin::Pin::new(&mut self.file).start_seek(position)
    }

    fn poll_complete(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<u64>> {
        std::pin::Pin::new(&mut self.file).poll_complete(cx)
    }
}

type MetaFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<MirrorMeta>> + Send + 'a>>;

impl tower_http::services::fs::File for MirrorFile {
    type Metadata = MirrorMeta;
    type MetadataFuture<'a> = MetaFuture<'a>;

    fn metadata(&self) -> MetaFuture<'_> {
        Box::pin(async move {
            match &self.from {
                Some(s) => Ok(MirrorMeta(s.meta.clone())),
                None => self.file.metadata().await.map(MirrorMeta),
            }
        })
    }
}

impl tower_http::services::fs::Backend for MirrorFs {
    type File = MirrorFile;
    type Metadata = MirrorMeta;
    type OpenFuture =
        std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<MirrorFile>> + Send>>;
    type MetadataFuture = MetaFuture<'static>;

    fn open(&self, path: PathBuf) -> Self::OpenFuture {
        let swap = self.0.clone().filter(|s| s.path == path);
        Box::pin(async move {
            if let Some(s) = swap
                && let Some(copy) = s.read.hit()
            {
                let opened = match tokio::fs::File::open(copy).await {
                    Ok(f) => f.metadata().await.map(|m| (f, m)),
                    Err(e) => Err(e),
                };
                match opened {
                    Ok((file, m)) if m.len() == s.meta.len() => {
                        s.used.store(true, std::sync::atomic::Ordering::Relaxed);
                        return Ok(MirrorFile {
                            file,
                            from: Some(s),
                        });
                    }
                    _ => s.read.failed(),
                }
            }
            let file = tokio::fs::File::open(path).await?;
            Ok(MirrorFile { file, from: None })
        })
    }

    fn metadata(&self, path: PathBuf) -> MetaFuture<'static> {
        Box::pin(async move { tokio::fs::metadata(path).await.map(MirrorMeta) })
    }
}

/// The entries of directory `rel` of what a repository serves (its
/// current version, or a mirror's received tree): `None` if it is not a
/// directory there, an error if it could not be read.
pub(crate) fn dir_entries(
    app: &App,
    s: &crate::Served,
    rel: &[String],
) -> std::result::Result<Option<Vec<ListEntry>>, String> {
    let rel_s = rel.join("/");
    if s.repo.kind == Kind::Mirror {
        let files = app.registry.tree(&s.repo.format).plain;
        let hidden = move |name: &str| mirror_hidden(files, name);
        if rel.iter().any(|x| hidden(x)) {
            return Ok(None);
        }
        let tree = s.repo.tree_dir();
        let full = tree.join(&rel_s);
        if inside(&tree, &full).is_none() || !full.is_dir() {
            return Ok(None);
        }
        return fs_entries(&tree, &full, hidden)
            .map(Some)
            .map_err(|e| e.to_string());
    }
    // A path no tree holds names no directory; the store failing to
    // read one is an error.
    let (Some(v), Ok(_)) = (s.current.as_ref(), pkgpod_engine::tree::split(&rel_s)) else {
        return Ok(None);
    };
    let objects = app.engine.objects();
    let Some(Entry::Dir { id }) = objects
        .resolve(&v.served(), &rel_s)
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let t = objects.get(&id).map_err(|e| e.to_string())?;
    Ok(Some(
        t.iter()
            .filter_map(|(name, e)| match e {
                Entry::Dir { .. } => Some(ListEntry {
                    name: name.clone(),
                    dir: true,
                    size: Some(0),
                    modified: None,
                }),
                Entry::Blob { size, meta, .. } => Some(ListEntry {
                    name: name.clone(),
                    dir: false,
                    size: Some(*size),
                    modified: meta.get("mtime").and_then(Value::as_i64).map(|t| {
                        std::time::UNIX_EPOCH + std::time::Duration::from_secs(t.max(0) as u64)
                    }),
                }),
                _ => None,
            })
            .collect(),
    ))
}

fn fs_entries(
    tree: &std::path::Path,
    dir: &std::path::Path,
    hidden: impl Fn(&str) -> bool,
) -> std::io::Result<Vec<ListEntry>> {
    let mut v = Vec::new();
    let rd = std::fs::read_dir(dir)?;
    for d in rd.flatten() {
        let Ok(name) = d.file_name().into_string() else {
            continue;
        };
        if hidden(&name) {
            continue;
        }
        if d.file_type().is_ok_and(|t| t.is_symlink()) && inside(tree, &d.path()).is_none() {
            continue;
        }
        let Ok(md) = std::fs::metadata(d.path()) else {
            continue;
        };
        v.push(ListEntry {
            name,
            dir: md.is_dir(),
            size: Some(if md.is_dir() { 0 } else { md.len() }),
            modified: md.modified().ok(),
        });
    }
    Ok(v)
}

pub use pkgpod_proto::query::params as query_params;

/// Writes a request body into a repository's store.
pub async fn body_to_store(
    store: pkgpod_base::store::Store,
    body: Body,
    limit: u64,
) -> Result<(Digest, u64), StoreError> {
    stream_to_store(store, body.into_data_stream(), limit).await
}

/// Bytes of a body gathered before they are written at once.
const WRITE_AT_ONCE: usize = 256 << 10;

/// Writes a stream of chunks into a repository's store: a chunk that
/// cannot be read, or more than `limit` bytes, is the client's fault;
/// what the store fails at is logged here, with the path it names, and
/// answered with none ([`StoreError`]). The file is started, written
/// (up to `WRITE_AT_ONCE` bytes at a time) and committed on blocking
/// threads, never on the async ones a slow disk would hold.
pub async fn stream_to_store<S, E>(
    store: pkgpod_base::store::Store,
    stream: S,
    limit: u64,
) -> Result<(Digest, u64), StoreError>
where
    S: futures_util::Stream<Item = Result<axum::body::Bytes, E>>,
    E: std::fmt::Display,
{
    let mut inc = pkgpod_proto::client::spawn_blocking({
        let s = store.clone();
        move || s.incoming()
    })
    .await
    .map_err(|e| store_failed(e, StoreError::store(None)))?
    .map_err(|e| store_failed(&e, StoreError::of(&e)))?;
    futures_util::pin_mut!(stream);
    let mut n = 0u64;
    let mut held: Vec<axum::body::Bytes> = Vec::new();
    let mut held_len = 0;
    loop {
        let next = stream.next().await;
        let ended = next.is_none();
        if let Some(chunk) = next {
            let chunk =
                chunk.map_err(|e| StoreError::Body(pkgpod_proto::form::reading_failed(e)))?;
            n += chunk.len() as u64;
            if n > limit {
                return Err(StoreError::TooLarge(limit));
            }
            held_len += chunk.len();
            held.push(chunk);
            if held_len < WRITE_AT_ONCE {
                continue;
            }
        }
        if !held.is_empty() {
            let chunks = std::mem::take(&mut held);
            held_len = 0;
            inc = pkgpod_proto::client::spawn_blocking(move || write_chunks(inc, &chunks))
                .await
                .map_err(|e| store_failed(e, StoreError::store(None)))?
                .map_err(|e| store_failed(&e, StoreError::of(&e)))?;
        }
        if ended {
            break;
        }
    }
    pkgpod_proto::client::spawn_blocking(move || store.commit(inc, None))
        .await
        .map_err(|e| store_failed(e, StoreError::store(None)))?
        .map_err(|e| store_failed(&e, StoreError::of(&e)))
}

/// Writes `chunks` into `inc`, given back to write on; blocks.
fn write_chunks(
    mut inc: pkgpod_base::store::Incoming,
    chunks: &[axum::body::Bytes],
) -> Result<pkgpod_base::store::Incoming, pkgpod_base::Error> {
    use std::io::Write;
    for c in chunks {
        inc.write_all(c)
            .map_err(|e| pkgpod_base::Error::io(inc.path(), e))?;
    }
    Ok(inc)
}

pub use pkgpod_proto::StoreError;

/// `answer`, of the store's failure `e` to take an upload: `e` is
/// logged whole, with the path in the store it names; `answer` names
/// none.
pub(crate) fn store_failed(e: impl std::fmt::Display, answer: StoreError) -> StoreError {
    tracing::error!("storing an upload: {e}");
    answer
}

pub use pkgpod_proto::body::MAX_UPLOAD;
pub use pkgpod_proto::form::MAX_FIELD;

/// A form field read whole, refused above `max` bytes (a field is
/// otherwise bounded only by the body's limit, gigabytes).
pub async fn field_capped(
    mut field: axum::extract::multipart::Field<'_>,
    max: usize,
) -> Result<Vec<u8>, Error> {
    let name = field.name().unwrap_or("").to_string();
    let mut out = Vec::new();
    while let Some(chunk) = field
        .chunk()
        .await
        .map_err(|e| Error::Invalid(pkgpod_proto::form::reading_failed(e)))?
    {
        if out.len() + chunk.len() > max {
            return Err(Error::Invalid(pkgpod_proto::form::field_too_large(
                &name, max,
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn put(
    app: Arc<App>,
    repo: pkgpod_engine::RepoInfo,
    rel: Vec<String>,
    caller: Caller,
    via: Option<pkgpod_engine::RepoInfo>,
    req: Request,
) -> Response {
    // Refused before its body is taken in: it is read off first.
    let refuse = |why: String| Error::Invalid(why).into_response();
    if repo.kind == Kind::Mirror {
        let r = refuse(format!("{} is a mirror: it takes no uploads", repo.name));
        return drained(req, r).await;
    }
    let mut params = query_params(req.uri().query().unwrap_or(""));
    // Lane s (P11a): a dry run, its refusals once its body is in told
    // 200 as what an upload would get.
    let dry = crate::api::dry_run::take(&mut params);
    let filename = rel.last().cloned();
    if app
        .registry
        .row(&repo.format)
        .is_some_and(|r| r.tree.put_path)
    {
        // The URL is where the file goes.
        let path = rel.join("/");
        if let Some(q) = params.get("path").and_then(Value::as_str)
            && q.trim_matches('/') != path
        {
            let r = refuse(format!(
                "the URL says {path:?} and ?path= says {q:?}: PUT to the file's own address"
            ));
            return drained(req, r).await;
        }
        if path.is_empty() {
            let r = refuse("PUT to the file's address: <repository>/<path>".into());
            return drained(req, r).await;
        }
        params["path"] = json!(path);
    }
    // The sum it is sent with, and its conditions ([`upload`]).
    let plain = app.registry.tree(&repo.format).plain;
    let want = match upload::sums(req.headers(), &mut params)
        .and_then(|w| upload::conditions(req.headers(), plain, &mut params).map(|()| w))
    {
        Ok(w) => w,
        Err(e) => return drained(req, e.into_response()).await,
    };
    // At most what the format takes in: refused as the body passes it,
    // with nothing of it kept, not after it is stored whole.
    let limit = app.registry.put_max(&repo.format);
    let dry_no = |e: Error| {
        let v = crate::api::dry_run::refused(&repo.name, &repo.format, &e);
        axum::Json(v).into_response()
    };
    let (sha256, size) = match body_to_store(repo.store(), req.into_body(), limit).await {
        Ok(x) => x,
        Err(e) if dry => return dry_no(Error::from(e)),
        Err(e) => return Error::from(e).into_response(),
    };
    if let Err(e) = upload::check_sums(want.as_deref(), &[sha256]) {
        return match dry {
            true => dry_no(e),
            false => e.into_response(),
        };
    }
    let up = Upload {
        sha256,
        size,
        filename,
    };
    if dry {
        let app2 = app.clone();
        let v = pkgpod_proto::client::spawn_blocking(move || {
            let ran = app2
                .engine
                .check_upload(&repo, &params)
                .map_err(Error::from)
                .and_then(|()| {
                    let f = app2.engine.format(&repo.format)?.clone();
                    let edits: pkgpod_proto::host::Edits<'_> =
                        Box::new(|cx, e| f.ingest(cx, &up, &params, e));
                    crate::protocols::write::dry_run(&app2, &repo, &caller, via.as_ref(), edits)
                        .map_err(Error::from)
                });
            crate::api::dry_run::answer(&app2, &repo, ran)
        })
        .await;
        return match v {
            Ok(v) => axum::Json(v).into_response(),
            Err(e) => Error::from(e).into_response(),
        };
    }
    // Into the repository the request found, not one made again under
    // its name since, and so its row: written while that one is there,
    // never in the Activity of one made again.
    let w = crate::protocols::writer(&app, &repo, &caller, via.as_ref());
    let app2 = app.clone();
    let res = pkgpod_proto::client::spawn_blocking(move || {
        app2.engine.check_upload(w.repo(), &params)?;
        w.upload("upload", &up, &params)
    })
    .await;
    match res {
        // Held for review: 202, why in plain text.
        Ok(Ok(out)) if out.held.is_some() => {
            let r = pkgpod_proto::reply::held(&repo.name, &out).expect("held");
            r.map(axum::body::Body::new)
        }
        Ok(Ok(out)) => {
            let mut r = (
                StatusCode::CREATED,
                axum::Json(json!({
                    "summary": out.summary,
                    "version": out.version.map(|v| v.seq),
                })),
            )
                .into_response();
            cache::set(r.headers_mut(), Class::Answer, StatusCode::CREATED);
            r
        }
        Ok(Err(e)) => Error::from(e).into_response(),
        Err(e) => Error::from(e).into_response(),
    }
}

// ---- listings ----

pub struct ListEntry {
    pub name: String,
    pub dir: bool,
    /// A file's size; `None` where it is not known (a proxy's listing of
    /// what is not fetched yet).
    pub size: Option<u64>,
    pub modified: Option<std::time::SystemTime>,
}

/// A directory listing; `incomplete`, a line under its header saying
/// what it may lack (a group's, of members that could not be read). A
/// HEAD has the GET's headers, its Content-Length too, and no body.
pub(crate) fn listing(
    path: &str,
    entries: Vec<ListEntry>,
    query: &str,
    head: bool,
    notes: &crate::ops::notes::Notes,
    incomplete: Option<&str>,
) -> Response {
    let none = Default::default();
    listing_counted(path, entries, query, head, notes, incomplete, &none)
}

/// [`listing`], what `files` says of a file (by its name) beside it: a
/// link to its versions' page, its metadata.
pub(crate) fn listing_counted(
    path: &str,
    mut entries: Vec<ListEntry>,
    query: &str,
    head: bool,
    notes: &crate::ops::notes::Notes,
    incomplete: Option<&str>,
    files: &std::collections::BTreeMap<String, history::Note>,
) -> Response {
    entries.retain(|e| e.dir || !notes.shown(&e.name));
    let page = listing_html_counted(path, entries, sort_of(query), notes, incomplete, files);
    listing_answer(page, head)
}

/// [`listing_counted`] of a hosted repository's directory: its root,
/// where `root` is the page of it ([`crate::console::root_of`]), with
/// what the repository is and how to use it above its files.
pub(crate) fn listing_root(
    path: &str,
    mut entries: Vec<ListEntry>,
    query: &str,
    head: bool,
    notes: &crate::ops::notes::Notes,
    files: &std::collections::BTreeMap<String, history::Note>,
    root: Option<crate::console::RootPage>,
) -> Response {
    let Some(root) = root else {
        return listing_counted(path, entries, query, head, notes, None, files);
    };
    entries.retain(|e| e.dir || !notes.shown(&e.name));
    #[cfg(test)]
    LISTINGS_MADE.with(|n| n.set(n.get() + 1));
    let (summary, table) = listing_table(path, entries, sort_of(query), files);
    let (head_note, foot_note) = note_sections(notes);
    let page = crate::console::root_html(&root, &table, &summary, &head_note, &foot_note);
    listing_answer(page, head)
}

/// A listing's order, as its query asks: by name, size or time, and
/// whether reversed.
fn sort_of(query: &str) -> (&'static str, bool) {
    let q = |k: &str| {
        query
            .split('&')
            .find_map(|kv| kv.strip_prefix(k).and_then(|v| v.strip_prefix('=')))
    };
    (
        match q("sort") {
            Some("size") => "size",
            Some("time") => "time",
            _ => "name",
        },
        q("order") == Some("desc"),
    )
}

/// A listing page's answer; a HEAD's has the GET's headers, its
/// Content-Length too, and no body.
fn listing_answer(page: String, head: bool) -> Response {
    let len = page.len();
    let mut r = (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            // The page has no script; a note's HTML cannot add one.
            (header::CONTENT_SECURITY_POLICY, LISTING_CSP),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        if head {
            Body::empty()
        } else {
            Body::from(page)
        },
    )
        .into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    cache::set(h, Class::Index, StatusCode::OK);
    r
}

pub(crate) const LISTING_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; \
    img-src 'self' https: data:; base-uri 'none'; form-action 'none'";

/// A plain tree's notes (a files repository's) in a directory of it,
/// read from the store; nothing for other formats. A HEAD reads them
/// too: its length is the GET's.
pub(crate) async fn tree_notes(
    repo: &pkgpod_engine::RepoInfo,
    t: &pkgpod_engine::tree::Tree,
) -> crate::ops::notes::Notes {
    use crate::ops::notes::{FOOTER, HEADER, MAX, Notes};
    if !crate::registry::get().tree(&repo.format).plain {
        return Notes::default();
    }
    let blobs: Vec<(String, pkgpod_base::Digest)> = [HEADER, FOOTER]
        .iter()
        .filter_map(|n| match t.get(*n) {
            Some(Entry::Blob { sha256, size, .. }) if *size <= MAX => {
                Some((n.to_string(), *sha256))
            }
            _ => None,
        })
        .collect();
    if blobs.is_empty() {
        return Notes::default();
    }
    let store = repo.store();
    pkgpod_proto::client::spawn_blocking(move || {
        Notes::load(|name| {
            let (_, d) = blobs.iter().find(|(n, _)| n == name)?;
            store.read(d).ok()
        })
    })
    .await
    .unwrap_or_default()
}

/// A files mirror's notes in a directory of its received tree: regular
/// files inside the tree only, never through a link.
fn fs_notes(tree: &std::path::Path, dir: &std::path::Path) -> crate::ops::notes::Notes {
    use crate::ops::notes::{MAX, Notes};
    Notes::load(|name| {
        let p = dir.join(name);
        let md = std::fs::symlink_metadata(&p).ok()?;
        if !md.is_file() || md.len() > MAX || inside(tree, &p).is_none() {
            return None;
        }
        std::fs::read(&p).ok()
    })
}

pub use pkgpod_base::wire::human;

#[cfg(test)]
thread_local! {
    /// The pages [`listing_html`] made on this thread: a test's count of
    /// what an answer costs.
    pub(crate) static LISTINGS_MADE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A directory listing in the manner of Caddy's file browser:
/// breadcrumb, directories first, name / size / modified, sortable;
/// `incomplete`, a line under the header.
pub fn listing_html(
    path: &str,
    entries: Vec<ListEntry>,
    sort: (&str, bool),
    notes: &crate::ops::notes::Notes,
    incomplete: Option<&str>,
) -> String {
    let none = Default::default();
    listing_html_counted(path, entries, sort, notes, incomplete, &none)
}

/// A directory's notes as the page shows them, above and below its
/// files.
fn note_sections(notes: &crate::ops::notes::Notes) -> (String, String) {
    let section = |h: &Option<String>, class: &str| {
        h.as_deref()
            .map(|h| format!("<section class=\"note {class}\">{h}</section>"))
            .unwrap_or_default()
    };
    (
        section(&notes.header, "head"),
        section(&notes.footer, "foot"),
    )
}

/// A listing's summary (directories, files, bytes) and its table, the
/// directories first, then in `key`'s order; files with versions link
/// their page, with their metadata.
fn listing_table(
    path: &str,
    mut entries: Vec<ListEntry>,
    (key, desc): (&str, bool),
    file_notes: &std::collections::BTreeMap<String, history::Note>,
) -> (String, String) {
    entries.sort_by(|a, b| {
        let o = match key {
            "size" => a.size.cmp(&b.size),
            "time" => a.modified.cmp(&b.modified),
            _ => a.name.cmp(&b.name),
        };
        b.dir.cmp(&a.dir).then(if desc { o.reverse() } else { o })
    });
    let dirs = entries.iter().filter(|e| e.dir).count();
    let files = entries.len() - dirs;
    let total: u64 = entries.iter().filter_map(|e| e.size).sum();
    let sort_link = |k: &str, label: &str| {
        let next_desc = k == key && !desc;
        let arrow = if k == key {
            if desc { " ↓" } else { " ↑" }
        } else {
            ""
        };
        format!(
            "<a href=\"?sort={k}&amp;order={}\">{label}{arrow}</a>",
            if next_desc { "desc" } else { "asc" }
        )
    };
    let mut rows = String::new();
    if path != "/" {
        rows.push_str("<tr><td><a href=\"../\">../</a></td><td></td><td></td></tr>\n");
    }
    for e in &entries {
        let href = percent_encode(&e.name) + if e.dir { "/" } else { "" };
        let when = e
            .modified
            .and_then(|m| jiff::Timestamp::try_from(m).ok())
            .map(|t| t.strftime("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_default();
        let mut kept = String::new();
        if let Some(n) = file_notes.get(&e.name).filter(|_| !e.dir) {
            if n.versions > 1 {
                kept.push_str(&format!(
                    " <a class=\"ver\" href=\"{}\">{} versions</a>",
                    html(&history::versions_href(&e.name)),
                    n.versions
                ));
            }
            if !n.meta.is_empty() {
                kept.push_str(&format!(" <span class=\"tag\">{}</span>", html(&n.meta)));
            }
        }
        rows.push_str(&format!(
            "<tr><td><a href=\"{}\">{}{}</a>{kept}</td><td class=\"num\">{}</td><td>{}</td></tr>\n",
            html(&href),
            html(&e.name),
            if e.dir { "/" } else { "" },
            match e.size {
                Some(n) if !e.dir => human(n),
                _ => "—".into(),
            },
            when
        ));
    }
    let summary = format!(
        "{dirs} director{}, {files} file{}, {}",
        if dirs == 1 { "y" } else { "ies" },
        if files == 1 { "" } else { "s" },
        human(total),
    );
    let table = format!(
        "<table class=\"list\"><thead><tr><th>{}</th><th class=\"num\">{}</th><th>{}</th></tr></thead>\n<tbody>\n{rows}</tbody></table>",
        sort_link("name", "Name"),
        sort_link("size", "Size"),
        sort_link("time", "Modified"),
    );
    (summary, table)
}

/// [`listing_html`], with files' versions linked ([`listing_counted`]).
fn listing_html_counted(
    path: &str,
    entries: Vec<ListEntry>,
    sort: (&str, bool),
    notes: &crate::ops::notes::Notes,
    incomplete: Option<&str>,
    file_notes: &std::collections::BTreeMap<String, history::Note>,
) -> String {
    #[cfg(test)]
    LISTINGS_MADE.with(|n| n.set(n.get() + 1));
    let (summary, table) = listing_table(path, entries, sort, file_notes);
    let shown = String::from_utf8_lossy(&percent_decode(path)).into_owned();
    let mut crumbs = String::from("<a href=\"/\">/</a>");
    let mut acc = String::from("/");
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        acc.push_str(seg);
        acc.push('/');
        let name = String::from_utf8_lossy(&percent_decode(seg)).into_owned();
        crumbs.push_str(&format!("<a href=\"{}\">{}</a>/", html(&acc), html(&name)));
    }
    let (note_head, note_foot) = note_sections(notes);
    let body = format!(
        "<div><h1 class=\"path\">{crumbs}</h1><p class=\"meta\">{summary}</p>{incomplete}</div>\n\
         {note_head}<section class=\"card\"><div class=\"table-wrap\">{table}</div></section>{note_foot}\n",
        incomplete = incomplete
            .map(|l| format!("<p class=\"meta\" role=\"status\">{}</p>", html(l)))
            .unwrap_or_default(),
    );
    let bar = format!(
        "<span class=\"site\">Index of</span><span class=\"where\">{}</span>",
        html(&shown)
    );
    crate::console::frame(&shown, &bar, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A browser names text/html itself, first; a package tool (pip
    /// names it last), curl or a wildcard does not.
    #[test]
    fn a_browser_is_told_by_its_accept() {
        let asks = |accept: &[&str]| {
            let mut h = HeaderMap::new();
            for a in accept {
                h.append(header::ACCEPT, HeaderValue::from_str(a).unwrap());
            }
            wants_html(&h)
        };
        assert!(asks(&[
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        ]));
        assert!(asks(&["application/json", "Text/HTML; q=1"]));
        for not in [
            &[][..],
            &["*/*"],
            &["text/*"],
            &["application/vnd.pypi.simple.v1+json"],
            &["text/html;q=0"],
            &["text/html; Q=0.5, application/json"],
            &[
                "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01",
            ],
        ] {
            assert!(!asks(not), "{not:?}");
        }
    }

    /// The URL handed to clients is the address's, with the port asked
    /// where the address names none: an IPv6 literal's ':' is no port.
    #[test]
    fn addr_setting_client_base_takes_the_port_asked() {
        let req = Request::new(Body::empty());
        let base = |u: &str, host: &str| {
            let at = ServedAt::parse(u, "r").unwrap();
            client_base(Some(&at), host, &[], &req)
        };
        assert_eq!(
            base("http://[::1]/x/", "[::1]:8080"),
            "http://[::1]:8080/x/"
        );
        assert_eq!(base("http://[::1]:9/x/", "[::1]:8080"), "http://[::1]:9/x/");
        assert_eq!(
            base("http://h.test/x", "h.test:8080"),
            "http://h.test:8080/x/"
        );
        assert_eq!(
            base("http://h.test:9/x", "h.test:8080"),
            "http://h.test:9/x/"
        );
        assert_eq!(base("https://h.test/", "h.test"), "https://h.test/");
    }

    /// What the store fails at is the server's fault, a 500 whose words
    /// name nothing of the store (the log has the path): where it cannot
    /// start a file, and where it cannot name one by its digest. The
    /// client's are 400s, as they were.
    #[tokio::test]
    async fn store_error_is_the_servers_and_names_no_path() {
        let d = tempfile::tempdir().unwrap();
        let store = pkgpod_base::store::Store::new(d.path().join("store"));
        let put = |limit: u64| {
            let store = store.clone();
            async move {
                body_to_store(store, Body::from("hello"), limit)
                    .await
                    .map_err(|e| (e.to_string(), Error::from(e).into_response()))
            }
        };
        let (got, _) = put(5).await.unwrap();
        assert_eq!(got, Digest::of(b"hello"));
        let (words, r) = put(4).await.unwrap_err();
        assert_eq!(words, "the upload is larger than 4 bytes");
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let blocked = [
            // A file where its files start.
            d.path().join("store/tmp"),
            // A file where the directory of hello's digest goes.
            d.path()
                .join("store")
                .join(&Digest::of(b"hello").hex()[..2]),
        ];
        for at in blocked {
            let _ = std::fs::remove_dir_all(d.path().join("store"));
            std::fs::create_dir_all(d.path().join("store/tmp")).unwrap();
            let _ = std::fs::remove_dir_all(&at);
            std::fs::write(&at, "").unwrap();
            let (words, r) = put(5).await.unwrap_err();
            assert_eq!(words, "the server could not store the upload", "{at:?}");
            assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR, "{at:?}");
            let body = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
            let body = String::from_utf8_lossy(&body);
            assert!(
                !body.contains(&*d.path().to_string_lossy()) && !body.contains("tmp"),
                "{at:?}: {body}"
            );
        }
    }

    /// A body that comes in many chunks, more than are written at once,
    /// is stored whole; one past its limit is refused as it passes it.
    #[tokio::test]
    async fn a_body_of_many_chunks_is_stored_whole() {
        let d = tempfile::tempdir().unwrap();
        let store = pkgpod_base::store::Store::new(d.path().join("store"));
        let chunk = axum::body::Bytes::from(vec![7u8; 10_000]);
        let chunks = |n: usize| {
            futures_util::stream::iter(
                (0..n).map(|_| Ok::<_, std::convert::Infallible>(chunk.clone())),
            )
        };
        let whole = vec![7u8; 10_000 * 100];
        let got = stream_to_store(store.clone(), chunks(100), 1 << 20)
            .await
            .unwrap();
        assert_eq!(got, (Digest::of(&whole), whole.len() as u64));
        assert_eq!(std::fs::read(store.path(&got.0)).unwrap(), whole);
        let e = stream_to_store(store, chunks(100), 999_999)
            .await
            .unwrap_err();
        assert!(matches!(e, StoreError::TooLarge(999_999)), "{e}");
    }

    /// A refused body is read off over HTTP/1 only, and not for a 429 or
    /// a 503: over HTTP/2 the refusal ends its stream alone, so reading
    /// the body would only hold its answer back (up to DRAIN_TIME), and
    /// a 429 or 503 sheds load (the HTTP/1 connection then closes). The
    /// body here is still coming; time is the test's own.
    #[tokio::test(start_paused = true)]
    async fn drain_skip_http2_and_busy_refusals() {
        use axum::http::Version;
        let answer = |code: u16| status(StatusCode::from_u16(code).unwrap());
        let app = Router::new()
            .route(
                "/{code}",
                axum::routing::any(move |axum::extract::Path(code): axum::extract::Path<u16>| {
                    std::future::ready(answer(code))
                }),
            )
            .route(
                "/drained/{code}",
                axum::routing::any(
                    move |axum::extract::Path(code): axum::extract::Path<u16>, req: Request| {
                        drained(req, answer(code))
                    },
                ),
            )
            .layer(axum::middleware::from_fn(drain_refused));
        for (version, path, coming, drains, closes) in [
            (Version::HTTP_11, "/403", true, true, true),
            (Version::HTTP_11, "/drained/403", true, true, true),
            (Version::HTTP_2, "/403", true, false, false),
            (Version::HTTP_2, "/drained/403", true, false, false),
            (Version::HTTP_2, "/429", true, false, false),
            (Version::HTTP_11, "/429", true, false, true),
            (Version::HTTP_11, "/503", true, false, true),
            (Version::HTTP_11, "/drained/429", true, false, true),
            (Version::HTTP_11, "/drained/503", true, false, true),
            (Version::HTTP_11, "/429", false, false, false),
        ] {
            let case = format!("{version:?} {path} coming={coming}");
            let body = if coming {
                Body::from_stream(
                    futures_util::stream::once(std::future::ready(Ok::<_, std::io::Error>(
                        axum::body::Bytes::from_static(b"hello"),
                    )))
                    .chain(futures_util::stream::pending()),
                )
            } else {
                Body::empty()
            };
            let req = axum::http::Request::builder()
                .method(Method::PUT)
                .uri(path)
                .version(version)
                .body(body)
                .unwrap();
            let t = tokio::time::Instant::now();
            let r = app.clone().oneshot(req).await.unwrap();
            let took = t.elapsed();
            assert_eq!(took >= DRAIN_TIME, drains, "{case}: {took:?}");
            assert_eq!(
                r.headers()
                    .get(header::CONNECTION)
                    .is_some_and(|v| v == "close"),
                closes,
                "{case}"
            );
        }
    }

    /// Which handler, by name.
    fn which(h: Handler) -> &'static str {
        match h {
            Handler::Group => "group",
            Handler::Proxy => "proxy",
            Handler::Protocol(_) => "protocol",
            Handler::Tree => "tree",
        }
    }

    fn repo_of(name: &str, format: &str, kind: Kind) -> pkgpod_engine::RepoInfo {
        pkgpod_engine::RepoInfo {
            id: 1,
            name: name.into(),
            format: format.into(),
            kind,
            storage: String::new(),
            storage_path: Default::default(),
            settings: json!({}),
            current: None,
            created: 0,
        }
    }

    /// What answers a request, and what its route declares: the tree's
    /// reads need read and its uploads write, each taking a leading
    /// label (but at a mirror, whose tree has none), its 405s need a
    /// read's rights first; a proxy's and a group's reads need
    /// read and their writes write, npm's own endpoints too (whose
    /// refusal is its 404 to who logged in), but `npm audit`'s POSTs,
    /// queries npm's protocol answers there as reads; a format's protocol
    /// declares its own. The tree's refusals are in the server's words, a
    /// proxy's and a group's in the format's.
    #[test]
    fn rights_dispatch_picks_the_declared_route() {
        use Kind::*;
        use pkgpod_proto::Need;
        use pkgpod_proto::route::Words;
        let (get, head, put, post, delete) = (
            Method::GET,
            Method::HEAD,
            Method::PUT,
            Method::POST,
            Method::DELETE,
        );
        let (read, write) = (Need::READ, Need::WRITE);
        let (fmt, server) = (Words::Format, Words::Server);
        // (format, kind, method, path, handler, need, label, words)
        type Row<'a> = (
            &'a str,
            Kind,
            &'a Method,
            &'a str,
            &'a str,
            Need,
            Label,
            Words,
        );
        let rows: &[Row] = &[
            (
                "files",
                Hosted,
                &get,
                "a/b.txt",
                "tree",
                read,
                Label::Leading,
                server,
            ),
            (
                "files",
                Hosted,
                &head,
                "@first/a",
                "tree",
                read,
                Label::Leading,
                server,
            ),
            (
                "deb",
                Mirror,
                &get,
                "@x/dists",
                "tree",
                read,
                Label::None,
                server,
            ),
            (
                "files",
                Hosted,
                &put,
                "@first/a",
                "tree",
                write,
                Label::Leading,
                server,
            ),
            (
                "deb",
                Mirror,
                &put,
                "@x/a",
                "tree",
                write,
                Label::None,
                server,
            ),
            (
                "deb",
                Hosted,
                &delete,
                "a",
                "tree",
                read,
                Label::None,
                server,
            ),
            ("deb", Hosted, &post, "", "tree", read, Label::None, server),
            (
                "pypi",
                Hosted,
                &post,
                "",
                "tree",
                write,
                Label::Leading,
                server,
            ),
            (
                "pypi",
                Hosted,
                &post,
                "legacy",
                "tree",
                write,
                Label::Leading,
                server,
            ),
            (
                "pypi",
                Hosted,
                &post,
                "@first/legacy",
                "tree",
                write,
                Label::Leading,
                server,
            ),
            (
                "pypi",
                Hosted,
                &post,
                "@first/simple",
                "tree",
                read,
                Label::None,
                server,
            ),
            (
                "pypi",
                Hosted,
                &post,
                "simple",
                "tree",
                read,
                Label::None,
                server,
            ),
            (
                "rpm",
                Hosted,
                &get,
                "el9/repodata/repomd.xml",
                "tree",
                read,
                Label::Leading,
                server,
            ),
            (
                "helm",
                Hosted,
                &get,
                "index.yaml",
                "tree",
                read,
                Label::Leading,
                server,
            ),
            ("npm", Group, &get, "hello", "group", read, Label::None, fmt),
            (
                "npm",
                Group,
                &put,
                "hello",
                "group",
                write,
                Label::None,
                fmt,
            ),
            (
                "npm",
                Group,
                &post,
                "-/npm/v1/security/audits/quick",
                "protocol",
                read,
                Label::None,
                fmt,
            ),
            (
                "npm",
                Proxy,
                &post,
                "-/npm/v1/security/advisories/bulk",
                "protocol",
                read,
                Label::None,
                fmt,
            ),
            (
                "npm",
                Group,
                &put,
                "-/npm/v1/security/audits/quick",
                "group",
                write,
                Label::None,
                fmt,
            ),
            (
                "npm",
                Proxy,
                &post,
                "-/npm/v1/security/audits",
                "proxy",
                write,
                Label::None,
                fmt,
            ),
            (
                "npm",
                Proxy,
                &head,
                "hello",
                "proxy",
                read,
                Label::None,
                fmt,
            ),
            (
                "npm",
                Proxy,
                &put,
                "hello",
                "proxy",
                write,
                Label::None,
                fmt,
            ),
            (
                "npm",
                Proxy,
                &delete,
                "-/package/hello/dist-tags/beta",
                "proxy",
                write,
                Label::None,
                fmt,
            ),
            ("files", Proxy, &put, "a", "proxy", write, Label::None, fmt),
            ("oci", Group, &put, "x", "group", write, Label::None, fmt),
            (
                "probe",
                Hosted,
                &get,
                "@first/a",
                "protocol",
                read,
                Label::Leading,
                fmt,
            ),
            (
                "probe",
                Hosted,
                &put,
                "a",
                "protocol",
                write,
                Label::Leading,
                fmt,
            ),
            (
                "probe",
                Hosted,
                &post,
                "",
                "protocol",
                Need::READ.logged_in(),
                Label::None,
                fmt,
            ),
            (
                "probe",
                Hosted,
                &get,
                "plain/a",
                "protocol",
                read,
                Label::None,
                server,
            ),
        ];
        let reg = crate::registry::get();
        for &(format, kind, method, path, handler, need, label, words) in rows {
            let case = format!("{format} {} {method} /{path}", kind.as_str());
            let rel = segments(path).unwrap();
            let (h, route) = routed(reg, &repo_of("r", format, kind), method, &rel);
            assert_eq!(which(h), handler, "{case}");
            assert_eq!(
                (route.need, route.label, route.words),
                (need, label, words),
                "{case}"
            );
        }
    }

    /// A mirror that keeps its syncs as versions takes a leading label
    /// as a hosted repository does (`@1/`, `@<label>/`, `@<time>/`); one
    /// that does not reads `@x` as a name.
    #[test]
    fn rights_a_versioned_mirror_takes_a_leading_label() {
        let reg = crate::registry::get();
        let mut m = repo_of("m", "deb", Kind::Mirror);
        let rel = segments("@1/dists").unwrap();
        assert_eq!(routed(reg, &m, &Method::GET, &rel).1.label, Label::None);
        m.settings = json!({"versions": true});
        let (h, route) = routed(reg, &m, &Method::GET, &rel);
        assert_eq!((which(h), route.label), ("tree", Label::Leading));
        let put = segments("@1/a").unwrap();
        let (_, route) = routed(reg, &m, &Method::PUT, &put);
        let write = pkgpod_proto::Need::WRITE;
        assert_eq!((route.need, route.label), (write, Label::Leading));
    }

    /// Every format's protocol declares its routes as they are answered
    /// today, matched as its handler matches them (method guards too),
    /// past a leading label where it takes one: what needs read, what
    /// writes (npm's unpublish at a revision too, R3), a login (NuGet's
    /// every method but a read writes, as its handler refused them);
    /// where a label is taken (Go's and RPM's where they took one, R10),
    /// and whose words a refusal is in (the server's at the notes the
    /// server writes at a repository's address, and at the formats whose
    /// handlers were refused in them); and a credential of the format's
    /// (NuGet's key at every route of a feed, its note too: R8).
    #[test]
    fn rights_every_format_declares_its_routes() {
        use pkgpod_proto::Need;
        use pkgpod_proto::route::{Credential, Words};
        // A hosted repository's `method path`: what answers it, what it
        // needs, its label, its words and its credential (`-`: none).
        const ROUTES: &str = "
            cargo GET / protocol read none server -
            cargo HEAD / protocol read none server -
            cargo GET /@first protocol read leading format -
            cargo GET /index/config.json protocol read leading format -
            cargo GET /@first/index/he/ll/hello protocol read leading format -
            cargo PUT /api/v1/crates/new protocol write leading format -
            cargo PUT /@first/api/v1/crates/new protocol write leading format -
            cargo POST /api/v1/crates/new protocol read leading format -
            cargo DELETE /api/v1/crates/a/1.0.0/yank protocol write leading format -
            cargo PUT /api/v1/crates/a/1.0.0/unyank protocol write leading format -
            cargo PUT /api/v1/crates/a/1.0.0/yank protocol read leading format -
            cargo DELETE /api/v1/crates/a/1.0.0/unyank protocol read leading format -
            cargo PUT /api/v1/crates/a/owners protocol read leading format -
            composer GET / protocol read leading server -
            composer GET /@first/p2/acme/hello.json protocol read leading server -
            composer PUT /x.zip tree write leading server -
            composer PUT /@first/x.zip tree write leading server -
            conan GET / protocol read none server -
            conan GET /@first protocol read leading format token
            conan GET /v1/ping protocol read leading format token
            conan GET /v2/users/authenticate protocol read leading format token
            conan POST /v2/conans/a protocol read leading format token
            conan PUT /v2/conans/a/1.0/_/_/revisions/r/files/f protocol write leading format token
            conan DELETE /@first/v2/conans/a/1.0/_/_ protocol write leading format token
            galaxy GET / protocol read leading format -
            galaxy GET /@first/api/v3/collections/t/h/ protocol read leading format -
            galaxy POST /api/v3/artifacts/collections/ protocol write leading format -
            galaxy POST /@first/api/v3/artifacts/collections protocol write leading format -
            galaxy PUT /api/v3/artifacts/collections protocol read leading format -
            gems POST /api/v1/gems protocol write none format -
            gems DELETE /api/v1/gems/yank protocol write none format -
            gems GET /api/v1/gems tree read leading server -
            go GET / protocol read none server -
            go GET /@first/example.com/m/@v/list protocol read leading server -
            go GET /example.com/m/@v/list protocol read none server -
            go GET /@v/list protocol read none server -
            go HEAD /@latest protocol read none server -
            go GET /@latest/x protocol read none server -
            go GET /@first protocol read none server -
            go PUT /x tree write leading server -
            helm GET /api/charts protocol read none format -
            helm HEAD /api/charts/web protocol read none format -
            helm POST /api/charts protocol write none format -
            helm PUT /api/charts protocol write none format -
            helm DELETE /api/charts/web/0.1.0 protocol write none format -
            npm GET / protocol read none server -
            npm GET /hello protocol read none format -
            npm GET /@acme/lib protocol read none format -
            npm PUT /hello protocol write none format -
            npm PUT /@acme/lib protocol write none format -
            npm PUT /hello/-rev/1-abc protocol write none format -
            npm DELETE /@acme/lib/-rev/1-abc protocol write none format -
            npm DELETE /hello/-/hello-1.0.0.tgz/-rev/1-abc protocol write none format -
            npm DELETE /hello protocol read none format -
            npm POST /hello protocol read none format -
            npm GET /-/whoami protocol login none format -
            npm PUT /-/whoami protocol login none format -
            npm GET /-/ping protocol read none format -
            npm GET /-/label/first/hello protocol read none format -
            npm GET /-/package/hello/dist-tags protocol read none format -
            npm PUT /-/package/hello/dist-tags/beta protocol write none format -
            npm DELETE /-/package/@acme/lib/dist-tags/beta protocol write none format -
            npm GET /-/package/hello/dist-tags/beta protocol read none format -
            npm POST /-/npm/v1/security/audits/quick protocol read none format -
            nuget GET / protocol read none server key
            nuget HEAD / protocol read none server key
            nuget GET /@first protocol read leading format key
            nuget GET /index.json protocol read leading format key
            nuget HEAD /@first/v3-flatcontainer/a/index.json protocol read leading format key
            nuget PUT /api/v2/package protocol write leading format key
            nuget PUT /@first/api/v2/symbolpackage protocol write leading format key
            nuget DELETE /@first/api/v2/package/a/1.0.0 protocol write leading format key
            nuget POST /index.json protocol write leading format key
            nuget DELETE /nope protocol write leading format key
            oci GET / protocol read none server -
            oci PUT /x protocol read none server -
            pub GET / protocol read none server -
            pub GET /@first protocol read leading format -
            pub GET /api/packages/hello protocol read leading format -
            pub GET /api/packages/versions/new protocol write leading format -
            pub GET /@first/api/packages/versions/new protocol write leading format -
            pub HEAD /api/packages/versions/new protocol read leading format -
            pub POST /api/packages/versions/upload protocol write leading format -
            pub GET /api/packages/versions/finalize protocol read leading format -
            rpm GET /el9.repo protocol read none server -
            rpm HEAD /@first/el9.repo protocol read leading server -
            rpm GET /@el9.repo protocol read none server -
            swift GET / protocol read none server -
            swift GET /@first protocol read leading format -
            swift POST / protocol read leading format -
            swift POST /login protocol read leading format -
            swift GET /team/hello protocol read leading format -
            swift PUT /team/hello/1.0.0 protocol write leading format -
            swift PUT /@first/team/hello/1.0.0 protocol write leading format -
            swift PUT /team/hello protocol read leading format -
            terraform GET / protocol read leading server signed
            terraform GET /@first/v1/modules/t/n/s/versions protocol read leading server signed
            terraform GET /v1/modules/t/n/s/1.0.0/download protocol read leading server signed
            terraform PUT /x tree write leading server -
        ";
        let reg = crate::registry::get();
        let mut formats = std::collections::BTreeSet::new();
        for line in ROUTES.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let f: Vec<&str> = line.split_whitespace().collect();
            let [
                format,
                method,
                path,
                handler,
                need,
                label,
                words,
                credential,
            ] = f[..]
            else {
                panic!("{line}");
            };
            let method = Method::from_bytes(method.as_bytes()).unwrap();
            let rel = segments(path).unwrap();
            let (h, r) = routed(reg, &repo_of("r", format, Kind::Hosted), &method, &rel);
            let need = match need {
                "read" => Need::READ,
                "write" => Need::WRITE,
                "login" => Need::READ.logged_in(),
                _ => panic!("{line}"),
            };
            let label = match label {
                "none" => Label::None,
                "leading" => Label::Leading,
                _ => panic!("{line}"),
            };
            let words = match words {
                "format" => Words::Format,
                "server" => Words::Server,
                _ => panic!("{line}"),
            };
            let credential = match credential {
                "-" => None,
                "signed" => Some(Credential::Signed),
                "key" => Some(Credential::ApiKey("x-nuget-apikey")),
                "token" => Some(Credential::PresentedToken),
                _ => panic!("{line}"),
            };
            assert_eq!(which(h), handler, "{line}");
            assert_eq!(
                (r.need, r.label, r.words, r.credential),
                (need, label, words, credential),
                "{line}"
            );
            // A key is read at every route of a format that takes one
            // (before the label and the rule: R8).
            if format == "nuget" && handler == "protocol" {
                assert_eq!(
                    r.credential,
                    Some(Credential::ApiKey("x-nuget-apikey")),
                    "{line}"
                );
            }
            if handler == "protocol" {
                formats.insert(format);
            }
        }
        // Every format with a protocol is here.
        let served: std::collections::BTreeSet<&str> = reg
            .rows()
            .iter()
            .map(|r| r.format.id())
            .filter(|f| *f != crate::registry::probe::ID && reg.serving(f).is_some())
            .collect();
        assert_eq!(formats, served);
        // The formats whose refusals the gate words in their own: the
        // registry holds their words.
        let seen = |r: pkgpod_proto::body::Response| {
            let ct = r.headers().get(header::CONTENT_TYPE).cloned();
            let b = futures_util::FutureExt::now_or_never(pkgpod_proto::body::to_bytes(
                r.into_body(),
                1 << 16,
            ))
            .expect("ready")
            .unwrap();
            (ct, b)
        };
        for format in [
            "cargo", "conan", "galaxy", "gems", "helm", "npm", "nuget", "pub", "swift",
        ] {
            let at = repo_of("r", format, Kind::Hosted);
            let refused = pkgpod_proto::Refused {
                why: pkgpod_proto::Refusal::Unauthenticated,
                repo: &at,
                name: "r",
            };
            assert_ne!(
                seen(reg.refusals(format).refusal(&refused)),
                seen(pkgpod_proto::refuse::server(&refused)),
                "{format}: its refusals in the server's words"
            );
        }
    }

    /// The protocols' glue refuses nothing and takes no label by
    /// itself: the dispatch does, from the routes' declarations.
    #[test]
    fn rights_the_glue_neither_refuses_nor_takes_labels() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/protocols");
        let mut files = Vec::new();
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                files.extend(std::fs::read_dir(&p).unwrap().map(|e| e.unwrap().path()));
            } else {
                files.push(p);
            }
        }
        assert!(files.len() > 10, "{files:?}");
        for f in files {
            let s = std::fs::read_to_string(&f).unwrap();
            for call in ["deny(", "take_label(", "strip_prefix('@')"] {
                assert!(!s.contains(call), "{}: {call}", f.display());
            }
        }
    }

    /// The words the formats' handlers refused in are their refusal
    /// hooks' now, the answers of today byte for byte, but the headers
    /// the server adds (the date; Vary and a private Cache-Control where
    /// the answer may not be shared): a 401 with the format's challenge
    /// or none (conan's), pub's naming the repository's address as the
    /// request reached it (here `http://127.0.0.1/<repo>/`); a logged-in
    /// caller without a role told the server's 404 in every format, as
    /// at a path no repository holds (R2); cargo's proxies and groups
    /// the server's words, but that a write is read through, in cargo's
    /// errors.
    #[test]
    fn rights_formats_word_their_refusals_as_today() {
        use pkgpod_proto::Refusal::*;
        // request | refusal | repository | kind | status | headers but
        // the length | body (`\n` a newline)
        const ROWS: &str = r#"
            cargo cpriv/index/config.json anon | Unauthenticated | cpriv | hosted | 401 | cache-control: no-cache; content-type: application/json; www-authenticate: Cargo | {"errors":[{"detail":"authentication required"}]}
            cargo cpriv HEAD noone | Hidden | cpriv | hosted | 404 | content-type: text/plain; charset=utf-8 | Not Found
            cargo publish cpub noone | Forbidden | cpub | hosted | 403 | cache-control: no-cache; content-type: application/json | {"errors":[{"detail":"no write access to cpub"}]}
            cargo publishes refused anon | Unauthenticated | cpub | hosted | 401 | cache-control: no-cache; content-type: application/json; www-authenticate: Cargo | {"errors":[{"detail":"authentication required"}]}
            cargo publishes refused noone | LabelReadOnly | cpub | hosted | 405 | cache-control: no-cache; content-type: application/json | {"errors":[{"detail":"a labelled version is read-only"}]}
            cargo publish cproxy anon | Unauthenticated | cproxy | proxy | 401 | content-type: text/plain; charset=utf-8; www-authenticate: Basic realm="pkgpod" | Unauthorized
            cargo publish cproxy noone | ReadThrough | cproxy | proxy | 405 | allow: GET, HEAD; cache-control: no-cache; content-type: application/json | {"errors":[{"detail":"cproxy is a proxy: it is read only"}]}
            cargo group cgroup writes reader | ReadThrough | cgroup | group | 405 | allow: GET, HEAD; cache-control: no-cache; content-type: application/json | {"errors":[{"detail":"cgroup is a group: it is read only"}]}
            cargo group cgroup HEAD index anon | Unauthenticated | cgroup | group | 401 | content-type: text/plain; charset=utf-8; www-authenticate: Basic realm="pkgpod" | Unauthorized
            cargo group cgroup HEAD index noone | Hidden | cgroup | group | 404 | content-type: text/plain; charset=utf-8 | Not Found
            conan kpriv/@first anon | Unauthenticated | kpriv | hosted | 401 | content-type: text/plain | log in: conan remote login <remote> token -p <token>
            conan upload kpub noone | Forbidden | kpub | hosted | 403 | content-type: text/plain | no write access to kpub
            galaxy galpriv anon | Unauthenticated | galpriv | hosted | 401 | cache-control: no-cache; content-type: application/json; www-authenticate: Token realm="pkgpod" | {"errors":[{"status":"401","code":"not_authenticated","title":"authentication required"}]}
            galaxy galpriv/@first/api/ noone | Hidden | galpriv | hosted | 404 | content-type: text/plain; charset=utf-8 | Not Found
            galaxy publish galpub noone | Forbidden | galpub | hosted | 403 | cache-control: no-cache; content-type: application/json | {"errors":[{"status":"403","code":"permission_denied","title":"no write access to galpub"}]}
            galaxy labelled noone | LabelReadOnly | galpub | hosted | 405 | cache-control: no-cache; content-type: application/json | {"errors":[{"status":"405","code":"method_not_allowed","title":"a labelled version is read-only"}]}
            gems push gempub anon | Unauthenticated | gempub | hosted | 401 | content-type: text/plain; charset=utf-8; www-authenticate: Basic realm="pkgpod" | authentication required
            gems push gempriv noone | Hidden | gempriv | hosted | 404 | content-type: text/plain; charset=utf-8 | Not Found
            gems push gempub noone | Forbidden | gempub | hosted | 403 | content-type: text/plain; charset=utf-8 | no write access to gempub
            helm hpriv/api/charts anon | Unauthenticated | hpriv | hosted | 401 | content-type: application/json; www-authenticate: Basic realm="pkgpod" | {"error":"not allowed"}
            helm hpriv/api/charts noone | Hidden | hpriv | hosted | 404 | content-type: text/plain; charset=utf-8 | Not Found
            helm push hpub noone | Forbidden | hpub | hosted | 403 | content-type: application/json | {"error":"not allowed"}
            nuget nupriv/index.json anon | Unauthenticated | nupriv | hosted | 401 | content-type: text/plain; charset=utf-8; www-authenticate: Basic realm="pkgpod" | authentication required
            nuget nupriv/index.json noone | Hidden | nupriv | hosted | 404 | content-type: text/plain; charset=utf-8 | Not Found
            nuget push nupub noone | Forbidden | nupub | hosted | 403 | content-type: text/plain; charset=utf-8 | no write access to nupub
            nuget labelled push nupub noone | LabelReadOnly | nupub | hosted | 405 | content-type: text/plain; charset=utf-8 | a labelled version is read-only
            pub dartpriv/api/packages/hello_pk anon | Unauthenticated | dartpriv | hosted | 401 | cache-control: no-cache; content-type: application/vnd.pub.v2+json; www-authenticate: Bearer realm="pub", message="use a pkgpod token: dart pub token add http://127.0.0.1/dartpriv/" | {"error":{"code":"401","message":"authentication required"}}
            pub dartpriv/api/packages/hello_pk noone | Hidden | dartpriv | hosted | 404 | content-type: text/plain; charset=utf-8 | Not Found
            pub dartpub/api/packages/versions/new noone | Forbidden | dartpub | hosted | 403 | cache-control: no-cache; content-type: application/vnd.pub.v2+json | {"error":{"code":"403","message":"no write access to dartpub"}}
            pub dartpub/@first/api/packages/versions/new noone | LabelReadOnly | dartpub | hosted | 405 | cache-control: no-cache; content-type: application/vnd.pub.v2+json | {"error":{"code":"405","message":"a labelled version is read-only"}}
            swift swpriv/@first/ anon | Unauthenticated | swpriv | hosted | 401 | content-type: application/problem+json; content-version: 1; www-authenticate: Bearer realm="pkgpod" | {"detail":"authentication required"}
            swift swpriv/@first/identifiers noone | Hidden | swpriv | hosted | 404 | content-type: text/plain; charset=utf-8 | Not Found
            swift publish swpub noone | Forbidden | swpub | hosted | 403 | content-type: application/problem+json; content-version: 1 | {"detail":"no write access to swpub"}
            swift publish labelled swpub anon | Unauthenticated | swpub | hosted | 401 | content-type: application/problem+json; content-version: 1; www-authenticate: Bearer realm="pkgpod" | {"detail":"authentication required"}
            swift publish labelled swpub noone | LabelReadOnly | swpub | hosted | 405 | content-type: application/problem+json; content-version: 1 | {"detail":"a labelled version is read-only"}
        "#;
        let reg = crate::registry::get();
        for line in ROWS.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let f: Vec<&str> = line.split(" | ").collect();
            let [case, why, name, kind, status, headers, body] = f[..] else {
                panic!("{line}");
            };
            let format = case.split(' ').next().unwrap();
            let why = match why {
                "Unauthenticated" => Unauthenticated,
                "Hidden" => Hidden,
                "Forbidden" => Forbidden,
                "LabelReadOnly" => LabelReadOnly,
                "ReadThrough" => ReadThrough,
                _ => panic!("{line}"),
            };
            let at = repo_of(name, format, Kind::parse(kind).unwrap());
            let r = pkgpod_proto::refuse::refuse_at(
                reg.refusals(format),
                &pkgpod_proto::Refused {
                    why,
                    repo: &at,
                    name,
                },
                &format!("http://127.0.0.1/{name}/"),
            );
            let st = r.status().as_u16();
            let mut got: Vec<(String, String)> = r
                .headers()
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
                .collect();
            let b = futures_util::FutureExt::now_or_never(pkgpod_proto::body::to_bytes(
                r.into_body(),
                1 << 16,
            ))
            .expect("ready")
            .unwrap();
            let b = String::from_utf8(b.to_vec()).unwrap();
            got.push(("content-length".into(), b.len().to_string()));
            got.sort();
            // A header's value may hold "; " (charset=), never ": ".
            let mut want: Vec<(String, String)> = Vec::new();
            for h in headers.split("; ") {
                match h.split_once(": ") {
                    Some((k, v)) => want.push((k.into(), v.into())),
                    None => want.last_mut().unwrap().1.push_str(&format!("; {h}")),
                }
            }
            let body = body.replace("\\n", "\n");
            want.push(("content-length".into(), body.len().to_string()));
            want.sort();
            assert_eq!(
                (st, got, b),
                (status.parse::<u16>().unwrap(), want, body),
                "{case}"
            );
        }
    }

    /// A declared route of a format's protocol, through the dispatch:
    /// the gate refuses in the format's words, with its challenge, but
    /// where the route says the server's and to a caller hidden the
    /// repository (the server's 404); a label is taken for a caller
    /// with a role, its version handed on, and one not there is not
    /// found; a write to a label is refused before the role. A signed
    /// URL lets a caller without a role read what it signs, its label
    /// taken (the path signed is the one asked, label and all); a caller
    /// with a role has no signature looked at.
    #[tokio::test(flavor = "multi_thread")]
    async fn rights_dispatch_gates_a_declared_protocol_route() {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::config::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        app.engine
            .create_repo(
                pkgpod_engine::NewRepo {
                    name: "pr".into(),
                    format: crate::registry::probe::ID.into(),
                    kind: Kind::Hosted,
                    storage: None,
                    settings: json!({}),
                },
                "test",
            )
            .unwrap();
        app.engine.republish("pr", "test").unwrap();
        app.engine
            .label("pr", "first", None, "", false, "test")
            .unwrap();
        let served = app.served("pr").unwrap();
        let ann = Caller {
            user: Some(crate::auth::User {
                id: 1,
                name: "ann".into(),
                admin: false,
                disabled: false,
                created: 0,
            }),
            scope: None,
        };
        let probe = "Probe realm=\"pkgpod\"";
        let (r, w) = (Some(Role::Read), Some(Role::Write));
        // (case, role, logged in, method, path, status, challenge, body)
        type Row<'a> = (
            &'a str,
            Option<Role>,
            bool,
            Method,
            &'a str,
            u16,
            Option<&'a str>,
            &'a str,
        );
        let rows: &[Row] = &[
            (
                "no role, anonymous",
                None,
                false,
                Method::GET,
                "a",
                401,
                Some(probe),
                "probe Unauthenticated",
            ),
            (
                "no role, logged in",
                None,
                true,
                Method::GET,
                "a",
                404,
                None,
                "Not Found",
            ),
            (
                "no role: the label stays, unread",
                None,
                false,
                Method::GET,
                "@nope/a",
                401,
                Some(probe),
                "probe Unauthenticated",
            ),
            (
                "a reader, at a label",
                r,
                true,
                Method::GET,
                "@first/a",
                200,
                None,
                "GET /a label Some(\"@first\") version Some(1)",
            ),
            (
                "a reader",
                r,
                false,
                Method::GET,
                "a",
                200,
                None,
                "GET /a label None version Some(1)",
            ),
            (
                "a label not there",
                r,
                true,
                Method::GET,
                "@nope/a",
                404,
                None,
                "Not Found",
            ),
            (
                "a reader's write, anonymous",
                r,
                false,
                Method::PUT,
                "a",
                401,
                Some(probe),
                "probe Unauthenticated",
            ),
            (
                "a reader's write",
                r,
                true,
                Method::PUT,
                "a",
                403,
                None,
                "probe Forbidden",
            ),
            (
                "a write at a label",
                w,
                true,
                Method::PUT,
                "@first/a",
                405,
                None,
                "probe LabelReadOnly",
            ),
            (
                "a writer's write",
                w,
                true,
                Method::PUT,
                "a",
                200,
                None,
                "PUT /a label None version Some(1)",
            ),
            (
                "a login, anonymous",
                r,
                false,
                Method::POST,
                "",
                401,
                Some(probe),
                "probe Unauthenticated",
            ),
            (
                "a login",
                r,
                true,
                Method::POST,
                "",
                200,
                None,
                "POST / label None version Some(1)",
            ),
            (
                "in the server's words",
                None,
                false,
                Method::GET,
                "plain/a",
                401,
                Some(pkgpod_proto::refuse::BASIC),
                "Unauthorized",
            ),
            (
                "signed, no role, anonymous",
                None,
                false,
                Method::GET,
                "signed/a?sig=signed/a",
                200,
                None,
                "GET /signed/a label None version Some(1)",
            ),
            (
                "signed, no role, logged in",
                None,
                true,
                Method::GET,
                "signed/a?sig=signed/a",
                200,
                None,
                "GET /signed/a label None version Some(1)",
            ),
            (
                "signed badly",
                None,
                false,
                Method::GET,
                "signed/a?sig=signed/b",
                401,
                Some(probe),
                "probe Unauthenticated",
            ),
            (
                "signed badly, logged in",
                None,
                true,
                Method::GET,
                "signed/a?sig=",
                404,
                None,
                "Not Found",
            ),
            (
                "signed at a label",
                None,
                false,
                Method::GET,
                "@first/signed/a?sig=@first/signed/a",
                200,
                None,
                "GET /signed/a label Some(\"@first\") version Some(1)",
            ),
            (
                "signed without the label",
                None,
                false,
                Method::GET,
                "@first/signed/a?sig=signed/a",
                401,
                Some(probe),
                "probe Unauthenticated",
            ),
            (
                "signed at a label not there",
                None,
                false,
                Method::GET,
                "@nope/signed/a?sig=@nope/signed/a",
                404,
                None,
                "Not Found",
            ),
            (
                "a reader's signature, not looked at",
                r,
                false,
                Method::GET,
                "@first/signed/a?sig=x",
                200,
                None,
                "GET /signed/a label Some(\"@first\") version Some(1)",
            ),
            (
                "a reader at a time: to the version's number",
                r,
                true,
                Method::GET,
                "@99991231/a",
                302,
                None,
                "Found",
            ),
            (
                "no role: the time stays, unread",
                None,
                false,
                Method::GET,
                "@99991231/a",
                401,
                Some(probe),
                "probe Unauthenticated",
            ),
            (
                "a time before the first version",
                r,
                true,
                Method::GET,
                "@19700101/a",
                404,
                None,
                "Not Found",
            ),
            (
                "a date that is none",
                r,
                true,
                Method::GET,
                "@20261341/a",
                404,
                None,
                "Not Found",
            ),
            (
                "a write at a time",
                w,
                true,
                Method::PUT,
                "@99991231/a",
                405,
                None,
                "probe LabelReadOnly",
            ),
        ];
        use std::sync::atomic::Ordering::SeqCst;
        let checked = &crate::registry::probe::SIGNED;
        for (case, role, logged_in, method, path, status, challenge, body) in rows {
            let before = checked.load(SeqCst);
            let caller = if *logged_in {
                ann.clone()
            } else {
                Caller::anonymous()
            };
            let (p, _) = path.split_once('?').unwrap_or((path, ""));
            let at = At {
                version: served.current.clone(),
                label: None,
                served: served.clone(),
                role: *role,
                caller,
                rel: segments(p).unwrap(),
                base: vec!["pr".into()],
                route: None,
                host: "h".into(),
                raw_path: format!("/pr/{p}"),
                via: None,
            };
            let req = Request::builder()
                .method(method.clone())
                .uri(format!("/pr/{path}"))
                .body(Body::empty())
                .unwrap();
            let res = serve_repo(app.clone(), at, req).await;
            let got_challenge = res
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .map(|v| v.to_str().unwrap().to_string());
            let st = res.status().as_u16();
            let b = axum::body::to_bytes(res.into_body(), 1 << 16)
                .await
                .unwrap();
            assert_eq!(
                (
                    st,
                    got_challenge.as_deref(),
                    std::str::from_utf8(&b).unwrap()
                ),
                (*status, *challenge, *body),
                "{case}: {method} /{path}"
            );
            let looked = checked.load(SeqCst) > before;
            let signed = p.split('/').any(|s| s == "signed");
            assert_eq!(
                looked,
                signed && role.is_none(),
                "{case}: signature looked at"
            );
        }
    }

    /// A read at a time's address is sent (302) to the same path, its
    /// query kept, at the number of the version current then, a path on
    /// the host asked; a time to come is now. Found again each time.
    #[tokio::test]
    async fn snapshot_time_addresses_send_to_the_version_s_number() {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::config::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        let new = |name: &str| pkgpod_engine::NewRepo {
            name: name.into(),
            format: crate::registry::probe::ID.into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        app.engine.create_repo(new("pr"), "test").unwrap();
        // Made at 1000 (1970-01-01T00:16:40Z).
        let id = app.engine.repo("pr").unwrap().id;
        app.engine
            .db()
            .write(|tx| tx.execute("UPDATE versions SET created = 1000 WHERE repo = ?1", [id]))
            .unwrap();
        let served = app.served("pr").unwrap();
        let ask = |method: Method, base: &[&str], path: &str| {
            let (p, _) = path.split_once('?').unwrap_or((path, ""));
            let prefix: String = base.iter().map(|b| format!("/{b}")).collect();
            let at = At {
                version: served.current.clone(),
                label: None,
                served: served.clone(),
                role: Some(Role::Read),
                caller: Caller::anonymous(),
                rel: segments(p).unwrap(),
                base: base.iter().map(|b| b.to_string()).collect(),
                route: None,
                host: "h".into(),
                raw_path: format!("{prefix}/{p}"),
                via: None,
            };
            let req = Request::builder()
                .method(method)
                .uri(format!("{prefix}/{path}"))
                .body(Body::empty())
                .unwrap();
            let app = app.clone();
            async move {
                let r = serve_repo(app, at, req).await;
                let h = |k: header::HeaderName| {
                    r.headers().get(k).map(|v| v.to_str().unwrap().to_string())
                };
                (
                    r.status().as_u16(),
                    h(header::LOCATION),
                    h(header::CACHE_CONTROL),
                )
            }
        };
        let to = |l: &str| (302, Some(l.to_string()), Some("no-cache".to_string()));
        let pr = ["pr"];
        for (path, want) in [
            ("@19700101T001640Z/a", "/pr/@1/a"),
            ("@19700101/x/a%20b/?q=1&r", "/pr/@1/x/a%20b/?q=1&r"),
            ("@99991231T235959Z", "/pr/@1/"),
            ("@99991231/", "/pr/@1/"),
        ] {
            assert_eq!(ask(Method::GET, &pr, path).await, to(want), "{path}");
        }
        assert_eq!(ask(Method::HEAD, &pr, "@19700101/a").await, to("/pr/@1/a"));
        let team = ["team", "pr"];
        let deep = ask(Method::GET, &team, "@19700102/b").await;
        assert_eq!(deep, to("/team/pr/@1/b"));
        let (st, ..) = ask(Method::GET, &pr, "@19700101T001639Z/a").await;
        assert_eq!(st, 404, "a second before the first version");
    }

    /// axum's Multipart, as the API reads forms, and
    /// pkgpod-proto's, as the moved formats do, refuse a field in the
    /// same words.
    #[tokio::test]
    async fn form_fields_refused_alike() {
        use axum::extract::FromRequest;
        const CT: &str = "multipart/form-data; boundary=b";
        let too_large =
            b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nxyz\r\n--b--\r\n";
        let cut_short = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nxy";
        for (body, words) in [
            (
                &too_large[..],
                "the form's field \"a\" is larger than 2 bytes",
            ),
            (
                &cut_short[..],
                "reading the upload: Error parsing `multipart/form-data` request",
            ),
        ] {
            let req = axum::http::Request::post("/")
                .header(header::CONTENT_TYPE, CT)
                .body(Body::from(body))
                .unwrap();
            let mut m = axum::extract::Multipart::from_request(req, &())
                .await
                .unwrap();
            let f = m.next_field().await.unwrap().unwrap();
            let axum_says = field_capped(f, 2).await.unwrap_err().to_string();
            assert_eq!(axum_says, words);
            let req = axum::http::Request::post("/")
                .header(header::CONTENT_TYPE, CT)
                .body(pkgpod_proto::body::full(body))
                .unwrap();
            let mut m = pkgpod_proto::form::Form::of(req, MAX_UPLOAD).unwrap();
            let f = m.next_field().await.unwrap().unwrap();
            assert_eq!(f.capped(2).await.unwrap_err(), axum_says);
        }
    }

    /// Each format's trees are kept by its own rows, then the rows of
    /// every tree, or revalidated where it has none; what a format names
    /// by its content is kept a year, hosted or mirrored; any other file
    /// of a stored version is revalidated, and every file of a plain
    /// tree.
    #[test]
    fn cache_class_tree_rules_are_each_format_s() {
        let tree = |format: &str, rel: &str| tree_class(format, rel, false);
        let stored = |format: &str, rel: &str| tree_class(format, rel, true);
        let kept = |rule| Class::Tree(rule);
        let hour = kept("public, max-age=3600");
        let revalidated = kept("no-cache");
        let by_hash = format!(
            "dists/noble/main/binary-amd64/by-hash/SHA256/{}",
            "ab".repeat(32)
        );
        let by_hash = by_hash.as_str();
        // The pool directory of a source package named by-hash.
        let pool_by_hash = "pool/main/b/by-hash/by-hash_1.0_all.deb";
        let primary = format!("el9/repodata/{}-primary.xml.gz", "ab".repeat(32));
        for (format, rel, want) in [
            ("deb", "dists/noble/InRelease", revalidated),
            ("deb", by_hash, Class::Content),
            ("deb", pool_by_hash, revalidated),
            // A pool file may get other content (a mirror's sync).
            ("deb", "pool/main/h/hello/hello_1_all.deb", revalidated),
            ("deb", "project/trace/acme", revalidated),
            ("deb", "README", hour),
            // Another format's tree has none of deb's rows.
            ("apk", "dists/noble/InRelease", hour),
            ("arch", "pool/packages/hello-1.0-1-x86_64.pkg.tar.zst", hour),
            ("rpm", by_hash, hour),
            // rpm's repodata named by its content, by rpm's own rule.
            ("rpm", &primary, Class::Content),
            ("rpm", "el9/repodata/repomd.xml", revalidated),
            ("rpm", "el9/repodata/repomd.xml.asc", revalidated),
            ("rpm", "el9/repodata/comps-f40.xml", hour),
            ("deb", &primary, hour),
            ("apk", "v3.22/main/x86_64/APKINDEX.tar.gz", revalidated),
            ("arch", "pk/x86_64/pk.db", revalidated),
            ("arch", "pk/x86_64/pk.db.sig", revalidated),
            ("arch", "pk/x86_64/pk.files.tar.gz", revalidated),
            ("apk", "pk/x86_64/pk.db", hour),
            ("deb", "key.pub", hour),
            // The rows of every tree.
            ("deb", "releases/noble/SHA256SUMS", revalidated),
            ("apk", "SHA256SUMS", revalidated),
            ("rpm", "key.asc", revalidated),
            ("arch", "images/disk.img", hour),
            // A format without rows of its own (whose trees are all
            // stored versions'), or one the registry does not know:
            // revalidated as a stored file is.
            ("go", "acme/hello/@v/v1.0.0.zip", Class::Stored),
            ("ipk", "x86_64/Packages", Class::Stored),
            ("ipk", "x86_64/hello_1.0_x86_64.ipk", Class::Stored),
            ("conda", "linux-64/repodata.json", Class::Stored),
            ("cran", "src/contrib/PACKAGES.gz", Class::Stored),
            ("helm", "index.yaml", Class::Stored),
            ("gems", "versions", Class::Stored),
            ("nope", "dists/noble/InRelease", Class::Stored),
            ("nope", "SHA256SUMS", Class::Stored),
            // A plain tree's every file.
            ("files", "images/disk.img", Class::Stored),
            ("files", by_hash, Class::Stored),
        ] {
            assert_eq!(tree(format, rel), want, "{format} {rel}");
        }
        // A stored version's file is revalidated (a replace, a rollback
        // put other content at its name), but what is named by its
        // content.
        for (format, rel, want) in [
            ("deb", "pool/main/h/hello/hello_1_all.deb", Class::Stored),
            ("deb", by_hash, Class::Content),
            ("deb", pool_by_hash, Class::Stored),
            ("deb", "dists/noble/InRelease", Class::Stored),
            ("rpm", &primary, Class::Content),
            ("rpm", "el9/repodata/repomd.xml", Class::Stored),
            ("rpm", "el9/repodata/primary.xml.gz", Class::Stored),
            ("rpm", "el9/hello-1.0-1.noarch.rpm", Class::Stored),
            (
                "arch",
                "pk/x86_64/hello-1.0-1-x86_64.pkg.tar.zst",
                Class::Stored,
            ),
            ("ipk", "x86_64/hello_1.0_x86_64.ipk", Class::Stored),
            ("apk", "v3.22/main/x86_64/hello-1.0-r0.apk", Class::Stored),
            ("helm", "charts/hello-1.0.0.tgz", Class::Stored),
            ("maven", "com/acme/x/1.0/x-1.0.jar", Class::Stored),
            ("files", by_hash, Class::Stored),
        ] {
            assert_eq!(stored(format, rel), want, "stored {format} {rel}");
        }
        // A proxy's metadata is revalidated, its files kept by its
        // format's rows for their names; a files proxy's revalidated.
        let up = |meta, file| Class::Upstream { meta, file };
        assert_eq!(
            upstream_class("maven", "x-1.0.jar", false),
            up(false, "public, max-age=3600")
        );
        assert_eq!(
            upstream_class("maven", "x-1.0.jar.sha1", false),
            up(false, "no-cache")
        );
        assert_eq!(
            upstream_class("npm", "hello", true),
            up(true, "public, max-age=3600")
        );
        assert_eq!(
            upstream_class("files", "disk.img", false),
            up(true, "public, max-age=3600")
        );
        assert_eq!(
            upstream_class("npm", "x.sha1", false),
            up(false, "public, max-age=3600")
        );
    }

    #[test]
    fn weak_validators_and_private_answers() {
        let e = "\"abc\"";
        for inm in ["\"abc\"", "W/\"abc\"", "\"x\", W/\"abc\"", " * "] {
            assert!(inm_matches(inm, e), "{inm}");
        }
        for inm in ["\"abcd\"", "W/\"x\"", "abc", ""] {
            assert!(!inm_matches(inm, e), "{inm}");
        }
        let answer = |cc: Option<&str>, st: StatusCode| {
            let mut r = status(st);
            if let Some(v) = cc {
                r.headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_str(v).unwrap());
            }
            private(&mut r);
            (
                r.headers()
                    .get(header::CACHE_CONTROL)
                    .map(|v| v.to_str().unwrap().to_string()),
                r.headers()[header::VARY].to_str().unwrap().to_string(),
            )
        };
        assert_eq!(
            answer(Some("public, max-age=31536000, immutable"), StatusCode::OK),
            (
                Some("private, max-age=31536000, immutable".into()),
                "Authorization".into()
            )
        );
        assert_eq!(
            answer(Some("no-cache"), StatusCode::OK).0.as_deref(),
            Some("private, no-cache")
        );
        for kept in ["no-store", "private, max-age=60"] {
            assert_eq!(answer(Some(kept), StatusCode::OK).0.as_deref(), Some(kept));
        }
        assert_eq!(answer(None, StatusCode::OK).0.as_deref(), Some("private"));
        // A 304 says nothing that would replace what the client keeps.
        assert_eq!(answer(None, StatusCode::NOT_MODIFIED).0, None);
    }

    #[test]
    fn mirror_trees_hide_engine_files() {
        for name in ["f_1_amd64.deb.pkgpod-part", ".rsync-partial", ".~tmp~"] {
            assert!(mirror_hidden(false, name), "{name}");
            assert!(mirror_hidden(true, name), "{name}");
        }
        assert!(mirror_hidden(false, ".treeinfo"));
        assert!(!mirror_hidden(true, ".treeinfo"));
        assert!(!mirror_hidden(false, "f_1_amd64.deb"));
    }

    /// A download of a mirror's file resumed with If-Range gets the rest
    /// only of the same file: after a sync replaced it, the whole new
    /// one, never the new one's tail after the old one's start.
    #[tokio::test]
    async fn mirror_ranges_are_of_the_same_file() {
        let d = tempfile::tempdir().unwrap();
        let tree = d.path().to_path_buf();
        let name = "f_1_amd64.deb";
        let rel = [name.to_string()];
        let path = format!("/m/{name}");
        std::fs::write(tree.join(name), "old content").unwrap();
        let get = |h: Vec<(header::HeaderName, String)>| {
            let mut req = Request::builder().uri(&path);
            for (k, v) in h {
                req = req.header(k, v);
            }
            serve_mirror(
                tree.clone(),
                &rel,
                &path,
                "deb",
                req.body(Body::empty()).unwrap(),
            )
        };
        let first = get(vec![]).await;
        let old = first.headers()[header::ETAG].to_str().unwrap().to_string();
        let old_date = first.headers()[header::LAST_MODIFIED]
            .to_str()
            .unwrap()
            .to_string();
        let range = |v: &str| {
            vec![
                (header::RANGE, "bytes=4-".to_string()),
                (header::IF_RANGE, v.to_string()),
            ]
        };
        let r = get(range(&old)).await;
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        // A sync puts other content there (and another time).
        let f = tree.join(name);
        std::fs::write(&f, "new content!").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&f)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_800_000_000))
            .unwrap();
        for cond in [old.as_str(), old_date.as_str()] {
            let r = get(range(cond)).await;
            assert_eq!(r.status(), StatusCode::OK, "{cond}");
            let body = axum::body::to_bytes(r.into_body(), 64).await.unwrap();
            assert_eq!(&body[..], b"new content!", "{cond}");
        }
        let new = get(vec![]).await.headers()[header::ETAG]
            .to_str()
            .unwrap()
            .to_string();
        // By its ETag, or by its Last-Modified as apt resumes.
        let date = httpdate::fmt_http_date(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_800_000_000),
        );
        for cond in [new.as_str(), date.as_str()] {
            let r = get(range(cond)).await;
            assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT, "{cond}");
            let body = axum::body::to_bytes(r.into_body(), 64).await.unwrap();
            assert_eq!(&body[..], b"content!", "{cond}");
        }
    }

    /// rsync keeps an upstream's file times, from before 1970 too: such a
    /// file is served with the nearest time an HTTP date can say, HEAD
    /// and ranges as any other. Other times out of that range are served
    /// with the same one, which so tells no contents apart: such a file
    /// has no ETag, is never answered 304, and is sent whole to an
    /// If-Range. A time past the year 9999 needs a filesystem that keeps
    /// it (tmpfs; ext4 stops at 2446), as with TMPDIR=/dev/shm; elsewhere
    /// it is served with what was kept, as any time is.
    #[tokio::test]
    async fn mirror_files_of_any_time_are_served() {
        let secs = std::time::Duration::from_secs;
        let at = |s| std::time::UNIX_EPOCH + secs(s);
        assert_eq!(http_time(at(253_402_300_800)), at(253_402_300_799));
        let t = std::time::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 123);
        assert_eq!(http_time(t), t);
        let d = tempfile::tempdir().unwrap();
        let tree = d.path().to_path_buf();
        let name = "f_1_amd64.deb";
        let rel = [name.to_string()];
        let file = tree.join(name);
        let path = format!("/m/{name}");
        for (t, want) in [
            // 1960-01-01, 1950-01-01
            (
                std::time::UNIX_EPOCH - secs(315_619_200),
                "Thu, 01 Jan 1970 00:00:00 GMT",
            ),
            (
                std::time::UNIX_EPOCH - secs(631_152_000),
                "Thu, 01 Jan 1970 00:00:00 GMT",
            ),
            // 10000-01-01
            (at(253_402_300_800), "Fri, 31 Dec 9999 23:59:59 GMT"),
        ] {
            std::fs::write(&file, "hello").unwrap();
            let f = std::fs::File::options().write(true).open(&file).unwrap();
            f.set_modified(t).unwrap();
            let kept = f.metadata().unwrap().modified().unwrap();
            drop(f);
            let timeless = kept == t;
            let want = if timeless {
                want.to_string()
            } else {
                httpdate::fmt_http_date(kept)
            };
            let get = |h: &[(header::HeaderName, &str)], m: Method| {
                let mut req = Request::builder().method(m).uri(&path);
                for (k, v) in h {
                    req = req.header(k, *v);
                }
                serve_mirror(
                    tree.clone(),
                    &rel,
                    &path,
                    "deb",
                    req.body(Body::empty()).unwrap(),
                )
            };
            let r = get(&[], Method::GET).await;
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.headers()[header::LAST_MODIFIED], want.as_str());
            assert_eq!(
                r.headers()[header::CONTENT_TYPE],
                "application/vnd.debian.binary-package"
            );
            assert_eq!(r.headers()[header::CACHE_CONTROL], tree_rule("deb", name));
            let etag = r.headers().get(header::ETAG);
            let etag = etag.map(|v| v.to_str().unwrap().to_string());
            assert_eq!(etag.is_none(), timeless, "{want}");
            let body = axum::body::to_bytes(r.into_body(), 64).await.unwrap();
            assert_eq!(&body[..], b"hello");

            let r = get(&[], Method::HEAD).await;
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.headers()[header::CONTENT_LENGTH], "5");
            assert_eq!(r.headers()[header::LAST_MODIFIED], want.as_str());

            let r = get(&[(header::RANGE, "bytes=1-2")], Method::GET).await;
            assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
            let body = axum::body::to_bytes(r.into_body(), 64).await.unwrap();
            assert_eq!(&body[..], b"el");

            // What a client kept: the time it was told, the ETag of it.
            let d = http_time(kept)
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
            let near = format!("\"{:x}.{:08x}-5\"", d.as_secs(), d.subsec_nanos());
            let etag = etag.unwrap_or(near);
            let (fresh, part) = if timeless {
                (StatusCode::OK, StatusCode::OK)
            } else {
                (StatusCode::NOT_MODIFIED, StatusCode::PARTIAL_CONTENT)
            };
            for h in [
                (header::IF_MODIFIED_SINCE, want.as_str()),
                (header::IF_NONE_MATCH, etag.as_str()),
            ] {
                let r = get(&[h], Method::GET).await;
                assert_eq!(r.status(), fresh, "{want}");
            }
            for cond in [want.as_str(), etag.as_str()] {
                let h = [(header::RANGE, "bytes=1-2"), (header::IF_RANGE, cond)];
                assert_eq!(get(&h, Method::GET).await.status(), part, "{cond}");
            }
        }
    }

    /// A Range of one span of bytes is answered 206 (416 past the end);
    /// any other (several spans, another unit, not a range) is ignored
    /// and the whole file sent, a stored file's and a mirror's alike.
    /// If-Match takes the ETag the server gave, or `*`; another, or a
    /// weak one, is 412, as is If-Unmodified-Since before the file's
    /// time.
    #[tokio::test]
    async fn one_range_and_if_match_by_the_etag_given() {
        let d = tempfile::tempdir().unwrap();
        let tree = d.path().to_path_buf();
        let name = "hello_1.0.0_all.deb";
        let file = tree.join(name);
        std::fs::write(&file, "hello world").unwrap();
        let rel = [name.to_string()];
        let path = format!("/m/{name}");
        let ask = |mirror: bool, h: Vec<(header::HeaderName, String)>| {
            let mut req = Request::builder().uri(&path);
            for (k, v) in h {
                req = req.header(k, v);
            }
            let req = req.body(Body::empty()).unwrap();
            let (tree, file, rel, path) = (tree.clone(), file.clone(), rel.clone(), path.clone());
            async move {
                let r = if mirror {
                    serve_mirror(tree, &rel, &path, "deb", req).await
                } else {
                    let t = Some(1_700_000_000);
                    serve_tagged(&file, "\"e\"", name, t, Class::Stored, req).await
                };
                let st = r.status();
                let body = axum::body::to_bytes(r.into_body(), 64).await.unwrap();
                (st, String::from_utf8_lossy(&body).into_owned())
            }
        };
        let whole = "hello world";
        for mirror in [false, true] {
            for (range, st, body) in [
                ("bytes=0-4", StatusCode::PARTIAL_CONTENT, "hello"),
                ("bytes=6-", StatusCode::PARTIAL_CONTENT, "world"),
                ("bytes=-5", StatusCode::PARTIAL_CONTENT, "world"),
                ("bytes=0-1,4-5", StatusCode::OK, whole),
                ("bytes=0-1, 4-5", StatusCode::OK, whole),
                ("items=0-4", StatusCode::OK, whole),
                ("bytes=x-", StatusCode::OK, whole),
                ("bytes=00-4", StatusCode::OK, whole),
                ("bytes=100-", StatusCode::RANGE_NOT_SATISFIABLE, ""),
            ] {
                let (got, b) = ask(mirror, vec![(header::RANGE, range.into())]).await;
                assert_eq!(got, st, "{mirror} {range}");
                if st != StatusCode::RANGE_NOT_SATISFIABLE {
                    assert_eq!(b, body, "{mirror} {range}");
                }
            }
        }
        let given = {
            let req = Request::builder().uri(&path).body(Body::empty()).unwrap();
            let r = serve_mirror(tree.clone(), &rel, &path, "deb", req).await;
            r.headers()[header::ETAG].to_str().unwrap().to_string()
        };
        for (mirror, etag) in [(false, "\"e\"".to_string()), (true, given)] {
            let weak = format!("W/{etag}");
            let both = format!("\"x\", {etag}");
            for (cond, st) in [
                (etag.as_str(), StatusCode::OK),
                (both.as_str(), StatusCode::OK),
                ("*", StatusCode::OK),
                ("\"x\"", StatusCode::PRECONDITION_FAILED),
                (weak.as_str(), StatusCode::PRECONDITION_FAILED),
            ] {
                let (got, _) = ask(mirror, vec![(header::IF_MATCH, cond.into())]).await;
                assert_eq!(got, st, "{mirror} {cond}");
            }
        }
        // Before the stored file's time, and after.
        for (since, st) in [
            (
                "Tue, 14 Nov 2023 22:13:19 GMT",
                StatusCode::PRECONDITION_FAILED,
            ),
            ("Tue, 14 Nov 2023 22:13:20 GMT", StatusCode::OK),
        ] {
            let h = vec![(header::IF_UNMODIFIED_SINCE, since.to_string())];
            assert_eq!(ask(false, h).await.0, st, "{since}");
        }
    }

    /// Answers of a mirror's files that end before their end are logged
    /// as kept blobs' are: one whose file ends short as a warning, with
    /// the file; a client that leaves as info, once a minute for each
    /// mirror. One read whole, a HEAD, or one never read is not.
    #[tokio::test]
    async fn mirror_file_answers_that_end_early_are_logged() {
        let log = crate::serving::proxy::tests::Logged::default();
        let _on = log.on();
        let d = tempfile::tempdir().unwrap();
        let tree = d.path().to_path_buf();
        let n = 2usize << 20;
        let big: Vec<u8> = (0..n).map(|b| (b % 251) as u8).collect();
        for name in ["whole.deb", "short.deb", "left.deb"] {
            std::fs::write(tree.join(name), &big).unwrap();
        }
        let ask = |name: &str, m: Method| {
            let path = format!("/m/{name}");
            let req = Request::builder().method(m).uri(&path);
            let req = req.body(Body::empty()).unwrap();
            let (tree, rel) = (tree.clone(), [name.to_string()]);
            async move { serve_mirror(tree, &rel, &path, "deb", req).await }
        };
        let r = ask("whole.deb", Method::GET).await;
        let got = axum::body::to_bytes(r.into_body(), usize::MAX).await;
        assert_eq!(got.unwrap().len(), n);
        let r = ask("whole.deb", Method::HEAD).await;
        assert_eq!(r.status(), StatusCode::OK);
        let got = axum::body::to_bytes(r.into_body(), usize::MAX).await;
        assert!(got.unwrap().is_empty());
        drop(ask("whole.deb", Method::GET).await);
        assert_eq!(log.of("GET /m/whole.deb"), []);

        // Its file cut short as it is read.
        let r = ask("short.deb", Method::GET).await;
        let file = tree.join("short.deb");
        let f = std::fs::File::options().write(true).open(&file).unwrap();
        f.set_len(n as u64 / 2).unwrap();
        let got = axum::body::to_bytes(r.into_body(), usize::MAX).await;
        assert_eq!(got.unwrap().len(), n / 2);
        let want = format!(
            "GET /m/short.deb: the answer ended after {} of {n} bytes: {} ended short of it",
            n / 2,
            std::fs::canonicalize(&file).unwrap().display()
        );
        assert_eq!(log.of("GET /m/short.deb"), [(tracing::Level::WARN, want)]);

        // A client that leaves, twice: told once.
        let mut first = 0;
        for _ in 0..2 {
            let r = ask("left.deb", Method::GET).await;
            let mut body = r.into_body().into_data_stream();
            first = body.next().await.unwrap().unwrap().len();
            assert!(first < n);
        }
        let want = format!("GET /m/left.deb: the client left after {first} of {n} bytes");
        assert_eq!(log.of("GET /m/left.deb"), [(tracing::Level::INFO, want)]);
    }

    #[test]
    fn paths_and_listing() {
        assert_eq!(segments("/a%20b/c/").unwrap(), ["a b", "c"]);
        for bad in [
            "/../etc",
            "/a/%2e%2e/b",
            "/a%2f..%2fb",
            "/a%2F%2e%2E",
            "/a%00",
            "/a\\b",
        ] {
            assert!(segments(bad).is_none(), "{bad}");
        }
        // An encoded slash separates (npm's @scope%2fname).
        assert_eq!(segments("/@team%2flib").unwrap(), ["@team", "lib"]);
        assert_eq!(segments("/a%2Fb").unwrap(), ["a", "b"]);
        let entries = vec![
            ListEntry {
                name: "b.deb".into(),
                dir: false,
                size: Some(2048),
                modified: None,
            },
            ListEntry {
                name: "<x>&\"".into(),
                dir: false,
                size: Some(1),
                modified: None,
            },
            ListEntry {
                name: "z dir".into(),
                dir: true,
                size: Some(0),
                modified: None,
            },
        ];
        let h = listing_html(
            "/ppa/pool/",
            entries,
            ("size", true),
            &Default::default(),
            None,
        );
        assert!(
            h.contains("&lt;x&gt;&amp;&quot;") && !h.contains("<x>"),
            "{h}"
        );
        assert!(
            h.contains("href=\"z%20dir/\"") && h.contains("href=\"../\""),
            "{h}"
        );
        assert!(
            h.find("z dir").unwrap() < h.find("b.deb").unwrap(),
            "directories first"
        );
        assert!(h.contains("2.0 KiB"), "{h}");
        assert_eq!(
            query_params("dists=noble,jammy&replace")["replace"],
            json!("true")
        );
        assert_eq!(
            content_type("dists/noble/InRelease"),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            content_type("pool/a/b.deb"),
            "application/vnd.debian.binary-package"
        );
    }

    /// A time stored before uploads were held to what an HTTP date can
    /// say is served as the last one it can.
    #[tokio::test]
    async fn times_after_the_year_9999_are_served() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("f");
        std::fs::write(&file, "x").unwrap();
        for t in [253_402_300_800, i64::MAX] {
            for since in [None, Some("Fri, 31 Dec 9999 23:59:59 GMT")] {
                let mut req = Request::new(Body::empty());
                if let Some(v) = since {
                    req.headers_mut()
                        .insert(header::IF_MODIFIED_SINCE, HeaderValue::from_static(v));
                }
                let r = serve_tagged(&file, "\"e\"", "f", Some(t), Class::Stored, req).await;
                assert_eq!(
                    r.status(),
                    if since.is_some() {
                        StatusCode::NOT_MODIFIED
                    } else {
                        StatusCode::OK
                    }
                );
                assert_eq!(
                    r.headers()[header::LAST_MODIFIED],
                    "Fri, 31 Dec 9999 23:59:59 GMT"
                );
            }
        }
    }

    /// A 304 says how long to keep the file as the 200 would: a cache
    /// in front takes it in place of what it kept, and so learns that a
    /// file it kept for an hour is now revalidated. It has no body, nor
    /// that body's type.
    #[tokio::test]
    async fn not_modified_says_what_the_file_would() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("f");
        std::fs::write(&file, "x").unwrap();
        for (class, cc) in [
            (Class::Stored, "no-cache"),
            (Class::Tree("public, max-age=3600"), "public, max-age=3600"),
            (Class::Content, pkgpod_proto::cache::IMMUTABLE),
        ] {
            let ask = |inm: Option<&'static str>| {
                let mut req = Request::new(Body::empty());
                if let Some(v) = inm {
                    req.headers_mut()
                        .insert(header::IF_NONE_MATCH, HeaderValue::from_static(v));
                }
                serve_tagged(&file, "\"e\"", "x-1.0.jar", None, class, req)
            };
            let ok = ask(None).await;
            assert_eq!(ok.status(), StatusCode::OK);
            assert_eq!(ok.headers()[header::CACHE_CONTROL], cc);
            let r = ask(Some("\"e\"")).await;
            assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
            assert_eq!(r.headers()[header::CACHE_CONTROL], cc, "{class:?}");
            assert_eq!(r.headers()[header::ETAG], "\"e\"");
            assert!(r.headers().get(header::CONTENT_TYPE).is_none());
            let body = axum::body::to_bytes(r.into_body(), 64).await.unwrap();
            assert!(body.is_empty(), "{body:?}");
        }
    }

    /// A tree upload into hello whose row is written once hello was
    /// deleted and made again: the row is not the new hello's.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deleted_repositorys_tree_upload_is_not_in_a_new_ones_activity() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let hello = || pkgpod_engine::NewRepo {
            name: "hello".into(),
            format: "files".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        let old = app.create_repo(hello(), "test").unwrap();
        let made = Arc::new(std::sync::Mutex::new(None));
        let (a, m) = (app.clone(), made.clone());
        *app.changed.lock().unwrap() = Some(Arc::new(move |repo: &str| {
            a.delete_repo(repo, "test", false).unwrap();
            *m.lock().unwrap() = Some(a.create_repo(hello(), "test").unwrap());
        }));
        let req = Request::builder()
            .method(Method::PUT)
            .uri("/hello/hello-1.0.0.txt")
            .body(Body::from("hello"))
            .unwrap();
        let rel = vec!["hello-1.0.0.txt".to_string()];
        let res = put(app.clone(), old, rel, Caller::anonymous(), None, req).await;
        *app.changed.lock().unwrap() = None;
        assert_eq!(res.status(), StatusCode::CREATED);
        let made = made.lock().unwrap().clone().expect("hello made again");
        let shown = app.auth.audit_for(made.id, 50).unwrap();
        assert!(
            shown.iter().all(|r| r["action"] != "upload"),
            "the deleted hello's upload is in the new hello's Activity: {shown:?}"
        );
    }

    /// The formats record what is done in a repository bound to the one
    /// the request found ([`pkgpod_proto::host::Host::audit_in`]), never
    /// by its name, which may be another's by the time the row is
    /// written.
    #[test]
    fn formats_record_rows_bound_to_the_repository_found() {
        fn walk(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats");
        let mut files = Vec::new();
        for e in std::fs::read_dir(&dir).unwrap() {
            let src = e.unwrap().path().join("src");
            if src.is_dir() {
                walk(&src, &mut files);
            }
        }
        assert!(files.len() > 40, "{files:?}");
        let mut bound = 0;
        for f in files {
            let s = std::fs::read_to_string(&f).unwrap();
            bound += s.matches("audit_in(").count();
            for call in [".audit(", "::audit("] {
                assert!(!s.contains(call), "{}: {call}", f.display());
            }
        }
        assert!(bound > 10, "{bound} rows recorded through audit_in");
    }

    /// A body of one byte, then nothing more, ever: a client that sends
    /// slowly.
    fn slow_body() -> Body {
        let first = futures_util::stream::iter([Ok::<_, std::io::Error>(
            axum::body::Bytes::from_static(b"x"),
        )]);
        Body::from_stream(first.chain(futures_util::stream::pending()))
    }

    /// A refused body that comes slowly is read off for a few seconds at
    /// most: then the refusal is answered, saying the connection closes.
    #[tokio::test(start_paused = true)]
    async fn drain_a_slow_body_for_a_few_seconds_at_most() {
        let app = Router::new()
            .fallback(|req: Request| drained(req, status(StatusCode::UNAUTHORIZED)))
            .layer(axum::middleware::from_fn(drain_refused));
        let req = Request::builder()
            .method(Method::PUT)
            .uri("/f/b.bin")
            .body(slow_body())
            .unwrap();
        let t = tokio::time::Instant::now();
        let r = tokio::time::timeout(std::time::Duration::from_secs(60), app.oneshot(req))
            .await
            .expect("answered while the body still comes")
            .unwrap();
        assert!(
            t.elapsed() <= std::time::Duration::from_secs(10),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(r.headers().get(header::CONNECTION).unwrap(), "close");
    }

    /// A body refused past a limit, as it came, is read no further once
    /// 16 MiB of it were: the answer says the connection closes (the
    /// client still sends what is not read), where it said nothing and
    /// the connection was closed under the client. A tree PUT past its
    /// format's limit, and `npm audit`'s query past the read-off's (npm
    /// leaves its body to the server).
    #[tokio::test(flavor = "multi_thread")]
    async fn drain_none_past_a_limit_and_say_the_connection_closes() {
        use base64::Engine;
        let (_d, app) = crate::serving::proxy::tests::app();
        app.auth.create_user("dev", "dev-password", false).unwrap();
        for (name, format, settings) in [
            ("cr", "cran", json!({})),
            ("js", "npm", json!({"visibility": "public"})),
        ] {
            let n = pkgpod_engine::NewRepo {
                name: name.into(),
                format: format.into(),
                kind: Kind::Hosted,
                storage: None,
                settings,
            };
            app.engine.create_repo(n, "test").unwrap();
        }
        app.auth.grant("cr", "user:dev", Role::Write).unwrap();
        let dev = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("dev:dev-password")
        );
        let cran = app.registry.put_max("cran");
        for (case, method, path, auth, past, want) in [
            (
                "a tree PUT past cran's limit",
                Method::PUT,
                "/cr/src/contrib/hello_1.0.0.tar.gz",
                Some(dev.as_str()),
                cran + 1,
                StatusCode::BAD_REQUEST,
            ),
            (
                "npm audit's query past its limit",
                Method::POST,
                "/js/-/npm/v1/security/audits/quick",
                None,
                (16 << 20) + 1,
                StatusCode::NOT_FOUND,
            ),
        ] {
            // Past the limit in one chunk (of zeroed pages, never
            // touched), then one that never comes.
            let first = axum::body::Bytes::from(vec![0u8; past as usize]);
            let chunks = futures_util::stream::iter([Ok::<_, std::io::Error>(first)])
                .chain(futures_util::stream::pending());
            let mut req = Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, "localhost");
            if let Some(a) = auth {
                req = req.header(header::AUTHORIZATION, a);
            }
            let req = req.body(Body::from_stream(chunks)).unwrap();
            let r = tokio::time::timeout(
                std::time::Duration::from_secs(60),
                router(app.clone()).oneshot(req),
            )
            .await
            .unwrap_or_else(|_| panic!("{case}: no answer"))
            .unwrap();
            assert_eq!(r.status(), want, "{case}");
            assert_eq!(
                r.headers()
                    .get(header::CONNECTION)
                    .and_then(|v| v.to_str().ok()),
                Some("close"),
                "{case}"
            );
        }
    }

    /// A refused request gives its place in the limit of requests at
    /// once back before its body is read off: more refused bodies that
    /// a client sends slowly than `max_requests` leave every place free
    /// (a request after them is answered, not 503), whoever refused
    /// them, the server's dispatch (no right, no repository) or a
    /// format (npm's 404 to `npm audit`); each is answered once its body
    /// was read for a few seconds, saying the connection closes.
    #[tokio::test(flavor = "multi_thread")]
    async fn limit_refused_bodies_are_read_off_outside_the_limit() {
        use crate::ops::limit::tests as limit_tests;
        use std::sync::atomic::AtomicBool;
        let (_d, app) = crate::serving::proxy::tests::app();
        crate::auth::keys::set_setting(&app.db, "max_requests", Some("4")).unwrap();
        app.limits.reread(&app.db);
        for (name, format, settings) in [
            ("f", "files", json!({})),
            ("js", "npm", json!({"visibility": "public"})),
        ] {
            let n = pkgpod_engine::NewRepo {
                name: name.into(),
                format: format.into(),
                kind: Kind::Hosted,
                storage: None,
                settings,
            };
            app.engine.create_repo(n, "test").unwrap();
        }
        let r = router(app.clone());
        let ask = |method: Method, path: &str, body: Body| {
            let req = Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, "localhost")
                .body(body)
                .unwrap();
            tokio::spawn(r.clone().oneshot(req))
        };
        let refusals = [
            (Method::PUT, "/f/b.bin", StatusCode::UNAUTHORIZED),
            (Method::GET, "/nowhere/b.bin", StatusCode::NOT_FOUND),
            (
                Method::POST,
                "/js/-/npm/v1/security/audits/quick",
                StatusCode::NOT_FOUND,
            ),
        ];
        let mut sent = Vec::new();
        for i in 0..9 {
            let (method, path, want) = refusals[i % 3].clone();
            let reading = Arc::new(AtomicBool::new(false));
            let answer = ask(method, path, limit_tests::watched_body(reading.clone()));
            limit_tests::read_off_or_answered(&reading, &answer).await;
            assert!(!answer.is_finished(), "{path}: answered before read off");
            assert_eq!(app.limits.serving.in_flight(), 0, "{path}");
            sent.push((path, want, answer));
        }
        let a = ask(Method::GET, "/js/hello", Body::empty()).await.unwrap();
        assert_eq!(a.unwrap().status(), StatusCode::NOT_FOUND);
        assert_eq!(app.limits.serving.refused(), 0);
        for (path, want, answer) in sent {
            let a = answer.await.unwrap().unwrap();
            assert_eq!(a.status(), want, "{path}");
            assert_eq!(a.headers()[header::CONNECTION], "close", "{path}");
        }
        assert_eq!(app.limits.serving.in_flight(), 0);
        assert!(!app.busy());
    }
}
