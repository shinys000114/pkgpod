// SPDX-License-Identifier: AGPL-3.0-only

//! A proxy's fallbacks (its `fallbacks` setting), as its fetches ask
//! them: a file whose digest the upstream's metadata gave is asked of
//! each in turn where the upstream fails ([`crate::fetch`] decides when),
//! at the place its format's rules say ([`ProxyRules::locate`]: its
//! path there, or where the fallback's own documents say, which are
//! read for that alone, kept nowhere and served to no one). It is asked
//! through the proxy's own client: at the reach of who set the
//! fallbacks, with the proxy's secret for the fallback's origin only.
//! What comes is kept only of the digest the upstream's metadata gave.

use std::sync::{Arc, Weak};

use futures_util::StreamExt;
use http::{HeaderMap, StatusCode};
use pkgpod_base::addr::{Address, HttpAddr, Use};
use pkgpod_engine::RepoInfo;
use pkgpod_engine::cache::CacheKind;
use pkgpod_proto::fetch::{Fallback, Fault, From, Key, UpError, UpRequest, UpResponse, Upstream};
use pkgpod_proto::rules::{Asked, BoxFuture, FallbackCx, ProxyRules};

use crate::App;

/// Where proxy `r` (at `generation` of its upstream) may fetch file `a`
/// from besides its upstream: each of `fallbacks`, in order, where its
/// format's rules take them and `a` is a file whose digest is known;
/// else none.
pub(crate) fn of(
    app: &Arc<App>,
    r: &RepoInfo,
    generation: i64,
    fallbacks: &[HttpAddr],
    a: &Asked,
) -> Vec<Fallback> {
    let Some(rules) = crate::registry::get().proxy_rules(&r.format) else {
        return Vec::new();
    };
    if a.kind != CacheKind::File || a.expect.is_none() {
        return Vec::new();
    }
    fallbacks
        .iter()
        .map(|f| Fallback {
            name: f.to_string(),
            from: From::Via(Arc::new(Located {
                app: Arc::downgrade(app),
                repo: r.id,
                generation,
                base: f.to_string(),
                asked: a.clone(),
                rules,
            })),
        })
        .collect()
}

/// A file at a fallback: found as its format's rules say, then asked
/// through the proxy's client.
struct Located {
    app: Weak<App>,
    repo: i64,
    generation: i64,
    /// The fallback's address, ending in `/`.
    base: String,
    asked: Asked,
    rules: &'static dyn ProxyRules,
}

/// What a fallback answers where it has no such file: a 404, which its
/// fetch tells as that (and keeps as no miss).
fn not_there(url: String) -> UpResponse {
    UpResponse {
        status: StatusCode::NOT_FOUND,
        headers: HeaderMap::new(),
        final_url: url,
        body: futures_util::stream::empty().boxed(),
    }
}

/// The words of `f`, a fault of the proxy's client.
fn words(f: Fault) -> String {
    match f {
        Fault::Upstream(_, why) => why,
        Fault::Here(f) => f.to_string(),
    }
}

impl Upstream for Located {
    fn send(&self, req: UpRequest) -> BoxFuture<'static, Result<UpResponse, UpError>> {
        let (app, repo, generation) = (self.app.clone(), self.repo, self.generation);
        let (base, asked, rules) = (self.base.clone(), self.asked.clone(), self.rules);
        Box::pin(async move {
            let app = app
                .upgrade()
                .ok_or_else(|| UpError::Refused("the server is stopping".into()))?;
            let cx = Cx {
                app: &app,
                repo,
                generation,
                base: &base,
            };
            let Some(url) = rules.locate(&cx, &asked).await else {
                return Ok(not_there(format!("{base}{}", asked.path)));
            };
            let up = app
                .fetch
                .upstream(repo, generation)
                .await
                .map_err(|f| UpError::Refused(words(f)))?;
            up.send(UpRequest {
                verb: req.verb,
                url,
                headers: req.headers,
            })
            .await
        })
    }
}

/// A fallback as a format's rules read it to find a file there.
struct Cx<'a> {
    app: &'a Arc<App>,
    repo: i64,
    generation: i64,
    base: &'a str,
}

impl FallbackCx for Cx<'_> {
    fn base(&self) -> &str {
        self.base
    }

    fn get<'a>(
        &'a self,
        url: &'a str,
        accept: Option<&'static str>,
        limit: u64,
    ) -> BoxFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move {
            let Ok(Address::Http(at)) = Address::parse(url, Use::Named) else {
                return None;
            };
            // Asked once for all who find files there meanwhile.
            let key = Key::get(self.repo, self.generation, format!("fallback {url}"));
            let got = self.app.fetch.side(key, From::Url(at), accept, limit).await;
            Some(got.ok()??.to_vec())
        })
    }
}

#[cfg(test)]
mod tests {
    use pkgpod_base::addr::{Address, Use};

    /// The formats whose files' digests are known before they are
    /// fetched take fallbacks (an OCI registry's blobs and manifests are
    /// named by theirs); a go or a files proxy does not, in words that
    /// say why; none is the same to all.
    #[test]
    fn fallback_settings_are_taken_where_digests_are_known() {
        let at = |format, text| Address::parse(text, Use::ProxyUpstream { format }).unwrap();
        for (format, text, taken) in [
            ("npm", "http://127.0.0.1:9/npm/", true),
            ("pypi", "http://127.0.0.1:9/simple/", true),
            ("cargo", "http://127.0.0.1:9/index/", true),
            ("maven", "http://127.0.0.1:9/maven2/", true),
            ("oci", "127.0.0.1:9/acme", true),
            ("go", "http://127.0.0.1:9/go/", false),
            ("files", "http://127.0.0.1:9/files/", false),
        ] {
            let a = at(format, text);
            let got = crate::serving::proxy::check_settings(format, Some(&a), &[&a]);
            assert_eq!(got.is_ok(), taken, "{format}: {got:?}");
            if let Err(e) = got {
                let e = e.to_string();
                assert!(e.starts_with("setting fallbacks: "), "{format}: {e}");
            }
            assert!(crate::serving::proxy::check_settings(format, Some(&a), &[]).is_ok());
        }
    }
}
