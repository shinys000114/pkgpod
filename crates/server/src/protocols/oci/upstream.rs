// SPDX-License-Identifier: AGPL-3.0-only

//! An OCI proxy's upstream, as the fetch coordinator asks it: the
//! registry client of pkgpod-mirror on a client of the Egress (at the
//! reach of who set the address), logged in with the proxy's upstream
//! secret. One is made for each proxy and generation of its upstream,
//! and again when its secret, its fallbacks or the server's egress
//! settings change: its Bearer tokens, kept by realm and scope, never go
//! to another upstream, nor to another proxy made later under the name.
//! Each of its fallbacks' registries is asked the same way, logged in
//! with the proxy's secret for that registry's origin.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use pkgpod_base::addr::{Address, HttpAddr, RegistryAddr, Use};
use pkgpod_mirror::oci::{self as client, Creds, Lack, Registry};
use pkgpod_net::{Options, Scope};
use pkgpod_proto::Failed;
use pkgpod_proto::fetch::{Fallback, Fault, From, UpError, UpRequest, UpResponse, Upstream, Verb};
use pkgpod_proto::rules::Failure;
use reqwest::Method;
use rusqlite::OptionalExtension;
use serde_json::Value;

use crate::App;
use crate::auth::seal::Secret;

/// A proxy's client not asked for this long goes, its tokens with it
/// (registries' tokens last minutes).
const IDLE: Duration = Duration::from_secs(3600);

/// Proxies' upstream registries: the one of each proxy's upstream now.
#[derive(Default)]
pub(crate) struct Upstreams {
    held: Mutex<HashMap<i64, Held>>,
}

struct Held {
    made: Made,
    up: Arc<RegistryUpstream>,
    fallbacks: Vec<Fallback>,
    used: Instant,
}

/// What a proxy's client is made of.
#[derive(PartialEq)]
struct Made {
    generation: i64,
    /// The generation of the server's Egress (its `upstream_allow` and
    /// `egress_proxy`).
    egress: u64,
    addr: RegistryAddr,
    trusted: bool,
    secret: Option<Secret>,
    /// Its fallbacks' registries, and the secrets for their origins.
    fallbacks: Vec<(RegistryAddr, Option<Secret>)>,
}

/// The server's own failure, logged.
fn here(what: &str, e: impl std::fmt::Display) -> Fault {
    tracing::error!("{what}: {e}");
    Fault::Here(Failed::default())
}

impl Upstreams {
    /// Proxy `repo`'s upstream as it is now: the generation of it, what
    /// asks it, and its fallbacks. Its address, whether a server admin
    /// set it and its generation are read together, so that what is
    /// fetched from one address is never kept as another's. Blocks.
    pub(crate) fn of(&self, app: &App, repo: i64) -> Result<pkgpod_oci::protocol::Sources, Fault> {
        let now: Option<(String, bool, i64)> = app
            .db
            .read(|c| {
                c.query_row(
                    "SELECT settings, addr_trusted, upstream_gen FROM repos WHERE id = ?1",
                    [repo],
                    |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?)),
                )
                .optional()
            })
            .map_err(|e: rusqlite::Error| here("reading a proxy's upstream", e))?;
        let Some((settings, trusted, generation)) = now else {
            return Err(Fault::Upstream(
                Failure::Nowhere,
                format!("proxy {repo} is gone"),
            ));
        };
        let v: Value = serde_json::from_str(&settings).unwrap_or_default();
        let text = v["upstream"].as_str().unwrap_or("");
        let addr = match Address::parse(text, Use::ProxyUpstream { format: "oci" }) {
            Ok(Address::Registry(a)) => a,
            _ => {
                return Err(Fault::Upstream(
                    Failure::Nowhere,
                    format!("{text:?} is not a registry"),
                ));
            }
        };
        let secret_of = |a: &RegistryAddr| {
            app.upstream_secret(repo, &a.origin())
                .map_err(|e| here("opening a proxy's upstream secret", e))
        };
        let secret = secret_of(&addr)?;
        let mut fallbacks = Vec::new();
        for f in v["fallbacks"].as_array().into_iter().flatten() {
            let text = f.as_str().unwrap_or("");
            if let Ok(Address::Registry(a)) =
                Address::parse(text, Use::ProxyUpstream { format: "oci" })
            {
                let s = secret_of(&a)?;
                fallbacks.push((a, s));
            }
        }
        let (egress, out) = app.egress_now();
        let made = Made {
            generation,
            egress,
            addr,
            trusted,
            secret,
            fallbacks,
        };
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        let at = Instant::now();
        held.retain(|_, h| at.duration_since(h.used) < IDLE);
        if let Some(h) = held.get_mut(&repo)
            && h.made == made
        {
            h.used = at;
            return Ok((generation, h.up.clone(), h.fallbacks.clone()));
        }
        // Each registry's host at the reach of who set the addresses.
        let asker = |addr: &RegistryAddr, secret: &Option<Secret>| {
            let scope = match made.trusted {
                true => Scope::Trusted(addr.root().host().clone()),
                false => Scope::Public,
            };
            let opts = Options::new(format!("pkgpod/{}", pkgpod_base::version()))
                .connect_timeout(Duration::from_secs(30))
                .read_timeout(Duration::from_secs(60));
            let http = out
                .client(scope, &opts)
                .map_err(|e| here("making an HTTP client", e))?;
            let creds = secret.clone().map(|s| match s {
                Secret::Basic { user, password } => Creds::Basic { user, password },
                Secret::Bearer { token } => Creds::Bearer(token),
            });
            Ok::<_, Fault>(Arc::new(RegistryUpstream(Arc::new(Asker {
                reg: Registry::new(http, creds),
                addr: addr.clone(),
            }))))
        };
        let up = asker(&made.addr, &made.secret)?;
        let mut fallbacks = Vec::new();
        for (a, s) in &made.fallbacks {
            fallbacks.push(Fallback {
                name: a.to_string(),
                from: From::Via(asker(a, s)?),
            });
        }
        held.insert(
            repo,
            Held {
                made,
                up: up.clone(),
                fallbacks: fallbacks.clone(),
                used: at,
            },
        );
        Ok((generation, up, fallbacks))
    }
}

/// A proxy's upstream registry, asked for what is at a path of the
/// proxy's cache (`<image>/manifests/<reference>`,
/// `<image>/blobs/<digest>`).
pub(crate) struct RegistryUpstream(Arc<Asker>);

struct Asker {
    reg: Registry,
    addr: RegistryAddr,
}

impl Upstream for RegistryUpstream {
    fn send(&self, req: UpRequest) -> BoxFuture<'static, Result<UpResponse, UpError>> {
        let me = self.0.clone();
        Box::pin(async move { me.ask(req).await })
    }
}

/// An answer without a body, of status `status`.
fn bare(status: StatusCode, headers: HeaderMap, path: &str) -> UpResponse {
    UpResponse {
        status,
        headers,
        final_url: path.to_string(),
        body: futures_util::stream::empty().boxed(),
    }
}

/// A registry's answer as the coordinator reads it: a manifest's media
/// type without its parameters. Where its body is cut off, the error
/// says where it was answered from (the origin after the redirects
/// followed, a blob's CDN; no path, which may be signed) and what came
/// under the error (a reset, a timeout).
fn answer(resp: reqwest::Response, path: &str) -> UpResponse {
    let status = resp.status();
    let mut headers = resp.headers().clone();
    let mt = client::media_type(&headers);
    if let Ok(v) = HeaderValue::from_str(&mt)
        && !mt.is_empty()
    {
        headers.insert(header::CONTENT_TYPE, v);
    }
    let from = resp.url().origin().ascii_serialization();
    let body = resp
        .bytes_stream()
        .map(move |c| {
            c.map_err(|e| UpError::Cut(format!("from {from}: {}", crate::fetch::words(e))))
        })
        .boxed();
    UpResponse {
        status,
        headers,
        final_url: path.to_string(),
        body,
    }
}

/// What a request with no answer to read came to: that the registry
/// has nothing there, a 404; its error, with the address and what it
/// said (that it needs credentials); or why it was not answered.
fn lacking(l: Lack, path: &str) -> Result<UpResponse, UpError> {
    use client::Fault as F;
    match l {
        Lack::Missing(_) => Ok(bare(StatusCode::NOT_FOUND, HeaderMap::new(), path)),
        Lack::Failed(F::Answered(st, why)) => Err(UpError::Answered(st, why)),
        Lack::Failed(F::Refused(e)) => Err(UpError::Refused(e)),
        Lack::Failed(F::Unanswered(e)) => Err(UpError::Unreachable(e)),
        Lack::Failed(F::Unusable(e) | F::Digest(e)) => Err(UpError::Unusable(e)),
    }
}

impl Asker {
    /// Where the proxy's cache path `path` is at the registry, the
    /// image's name there, and whether it is a manifest's.
    fn at(&self, path: &str) -> Result<(HttpAddr, String, bool), UpError> {
        let bad = || UpError::Refused(format!("{path}: not a manifest's or a blob's path"));
        let (rest, last) = path.rsplit_once('/').ok_or_else(bad)?;
        let (image, kind) = rest.rsplit_once('/').ok_or_else(bad)?;
        if !matches!(kind, "manifests" | "blobs") {
            return Err(bad());
        }
        let name = client::upstream_name(&self.addr, image);
        let url = self
            .addr
            .root()
            .join(&format!("v2/{name}/{kind}/{last}"))
            .map_err(|e| UpError::Refused(e.to_string()))?;
        Ok((url, name, kind == "manifests"))
    }

    /// What the registry answers `req`. That it has nothing there, as
    /// it says it ([`client::missing`]: an unknown code, an anonymous
    /// refusal), is a 404; another error a failure. A HEAD's error
    /// has no body to say which: the GET's is read for it (a HEAD that
    /// is answered asks for no body).
    async fn ask(&self, req: UpRequest) -> Result<UpResponse, UpError> {
        let path = req.url;
        let (url, name, manifest) = self.at(&path)?;
        let mut headers = req.headers;
        if manifest && !headers.contains_key(header::ACCEPT) {
            headers.insert(
                header::ACCEPT,
                HeaderValue::from_static(client::ACCEPT_MANIFESTS),
            );
        }
        let method = req.verb.method();
        let resp = match self.reg.ask(method, &url, &name, &headers).await {
            Ok(r) => r,
            Err(l) => return lacking(l, &path),
        };
        let st = resp.status();
        let plain = matches!(
            st,
            StatusCode::NOT_MODIFIED | StatusCode::NOT_FOUND | StatusCode::GONE
        );
        if st.is_success() || plain {
            return Ok(answer(resp, &path));
        }
        let what = url.to_string();
        let lack = if req.verb == Verb::Head {
            drop(resp);
            match self.reg.ask(Method::GET, &url, &name, &headers).await {
                Ok(r) if r.status().is_success() => {
                    return Ok(bare(r.status(), r.headers().clone(), &path));
                }
                Ok(r) => self.reg.refused(&what, r).await,
                Err(l) => l,
            }
        } else {
            self.reg.refused(&what, resp).await
        };
        lacking(lack, &path)
    }
}

#[cfg(test)]
mod tests {
    /// A proxy reads a manifest as large as a push may be.
    #[test]
    fn caps_a_proxy_reads_a_manifest_as_large_as_a_push() {
        assert_eq!(
            pkgpod_mirror::oci::MAX_MANIFEST,
            pkgpod_oci::MAX_MANIFEST as u64
        );
    }
}
