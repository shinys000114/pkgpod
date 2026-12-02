// SPDX-License-Identifier: AGPL-3.0-only

//! The OCI registry's side in the server: its protocol is pkgpod-oci's
//! ([`pkgpod_oci::protocol`]); here are what the server lends it (the
//! App as its [`Host`], the routes' names, the upstream registries'
//! clients) and which requests are its.

mod host;
mod upstream;

use std::sync::Arc;

use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::response::Response;
use futures_util::future::BoxFuture;
use pkgpod_engine::Kind;
use pkgpod_proto::Route;

use crate::App;
use crate::serving::{At, client_note, note_route};

pub use pkgpod_oci::protocol::{
    Fetch, Fetched, Got, Host, Names, State, Upstream, handle, pin_closure,
};
pub(crate) use upstream::Registries;

/// Is `/v2/<rest>` on `host` the registry's: a name that resolves to an
/// OCI repository, or the bare `/v2/` (the version check clients make
/// first)? That is the registry's where an OCI repository has an address
/// on the host, or where one without addresses is reachable and no other
/// repository's address covers `/v2`. So is a name no repository holds,
/// where `/v2/` is the registry's and no other repository's address
/// covers the path: the registry answers it as a private repository's to
/// who has no role on it (the rights rule: as if it were not there),
/// where the server's own 404 would tell the two apart. Otherwise the
/// request is routed as any other (a file tree may have a `v2/`).
pub fn claims(table: &crate::routes::Table, host: &str, rest: &[String]) -> bool {
    if rest.is_empty() {
        if table.has_addressed_registry(host) {
            return true;
        }
        return table.has_registry(host)
            && !matches!(
                table.route(host, &["v2".to_string()]),
                crate::routes::Hit::Repo { repo, .. } if !table.is_oci(&repo)
            );
    }
    if claimed(table, host, rest).is_some() {
        return true;
    }
    if pkgpod_oci::protocol::parse_target(rest).is_none() || !claims(table, host, &[]) {
        return false;
    }
    let path: Vec<String> = std::iter::once("v2".to_string())
        .chain(rest.iter().cloned())
        .collect();
    matches!(table.route(host, &path), crate::routes::Hit::None)
}

/// The repository `/v2/<rest>` on `host` goes to, if any.
pub fn claimed(table: &crate::routes::Table, host: &str, rest: &[String]) -> Option<String> {
    let (name, _) = pkgpod_oci::protocol::parse_target(rest)?;
    table.registry(host, &name).map(|(repo, _)| repo)
}

/// An OCI repository's address, as a browser sees it (images go by
/// /v2/): every request there is its.
pub(crate) struct Serving;

impl crate::registry::Serve for Serving {
    fn claims(&self, _: &Method, _: &[String]) -> bool {
        true
    }

    /// Whatever the method, the note (a 404 below the address): a
    /// read, refused in the server's words.
    fn route(&self, _: &Method, _: &[String], _: Kind) -> Route {
        note_route()
    }

    fn serve(&self, app: Arc<App>, at: At, req: Request) -> BoxFuture<'static, Response> {
        Box::pin(Serving::answer(app, at, req))
    }
}

impl Serving {
    async fn answer(_app: Arc<App>, at: At, _req: Request) -> Response {
        let At {
            served,
            rel,
            base,
            host,
            ..
        } = at;
        // Images go by /v2/; the stored tree is not for browsing.
        let at = if base.is_empty() {
            host.clone()
        } else {
            format!("{host}/{}", base.join("/"))
        };
        let st = if rel.is_empty() {
            StatusCode::OK
        } else {
            StatusCode::NOT_FOUND
        };
        client_note(
            st,
            format!(
                "{}: a container image registry.\n\n  docker pull {at}/<image>:<tag>\n  docker push {at}/<image>:<tag>\n\nIts images are listed in pkgpod's console.\n",
                served.repo.name
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use http::StatusCode;
    use pkgpod_base::Digest;
    use pkgpod_engine::RepoInfo;

    use super::*;

    fn segs(s: &str) -> Vec<String> {
        s.split('/').map(String::from).collect()
    }

    /// A table of `routes` (address, repository) and repositories
    /// without addresses, of which `oci` are OCI's.
    fn table(routes: &[(&str, &str)], unrouted: &[&str], oci: &[&str]) -> crate::routes::Table {
        let mut t = crate::routes::Table::default();
        for (u, repo) in routes {
            let (scheme, host, prefix) = crate::routes::parse_url(u).unwrap();
            t.routes.push(crate::routes::Route {
                scheme,
                host,
                prefix,
                repo: repo.to_string(),
            });
        }
        t.unrouted = unrouted.iter().map(|s| s.to_string()).collect();
        t.oci = oci.iter().map(|s| s.to_string()).collect();
        t
    }

    /// A name no repository holds is the registry's wherever its `/v2/`
    /// is and no other repository's address covers the path: answered
    /// as a private repository's, not by the server's own 404 that
    /// told the two apart. Where the host's root is another format's
    /// repository, or another's address covers the path, it is still
    /// that repository's; where no registry is reached, no one's.
    #[test]
    fn oci_unknown_names_are_the_registry_s_where_its_v2_is() {
        let t = table(
            &[
                ("http://reg.test/", "rootreg"),
                ("http://both.test/", "site"),
                ("http://both.test/team/", "imgs"),
                ("http://sub.test/v2/x/", "tree"),
            ],
            &["opriv", "f"],
            &["rootreg", "imgs", "opriv"],
        );
        let at = |host: &str, rest: &str| claims(&t, host, &segs(rest));
        for rest in [
            "onone/app/manifests/1",
            "onone/app/blobs/sha256:x",
            "onone/app/tags/list",
            "onone/app/referrers/sha256:x",
            "onone/app/blobs/uploads",
            "onone/app/blobs/uploads/x",
            "opriv/manifests/1",
            "f/app/manifests/1",
            "opriv/app/manifests/1",
        ] {
            assert!(at("any.test", rest), "{rest}");
            assert!(at("reg.test", rest), "reg.test {rest}");
            assert!(at("sub.test", rest), "sub.test {rest}");
        }
        // Not a registry's path: as before, whoever's it is.
        for rest in ["_catalog", "onone/app/other", "opriv/app/other"] {
            assert!(!at("any.test", rest), "{rest}");
        }
        // Another format's root, a registry under a path of its host.
        assert!(at("both.test", "team/app/manifests/1"));
        assert!(!at("both.test", "onone/app/manifests/1"));
        // Another format's address under /v2/.
        assert!(!at("sub.test", "x/app/manifests/1"));
        // No registry reached.
        let none = table(&[("http://reg.test/", "rootreg")], &["f"], &["rootreg"]);
        assert!(!claims(&none, "any.test", &segs("onone/app/manifests/1")));
        assert!(claims(&none, "reg.test", &segs("onone/app/manifests/1")));
    }

    /// An image manifest whose config names `c`.
    fn manifest(c: char) -> Vec<u8> {
        format!(
            r#"{{"schemaVersion":2,"mediaType":"{}","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:{}","size":2}},"layers":[]}}"#,
            pkgpod_oci::OCI_MANIFEST,
            c.to_string().repeat(64)
        )
        .into_bytes()
    }

    /// A stand-in registry with image `x/app`, whose tag 1.0 names the
    /// manifest `answer` gives for the `n`th request (from 1), after its
    /// delay. Also how many were made.
    fn registry(
        answer: impl Fn(usize) -> (u64, char) + Send + Sync + 'static,
    ) -> (String, Arc<Mutex<Vec<usize>>>) {
        use crate::serving::proxy::tests::{reply, stub};
        let asked = Arc::new(Mutex::new(Vec::new()));
        let asked2 = asked.clone();
        let up = stub(move |n, path, c| {
            if path != "/v2/x/app/manifests/1.0" {
                return reply(c, "404 Not Found", b"");
            }
            asked2.lock().unwrap().push(n);
            let (delay, m) = answer(n);
            std::thread::sleep(std::time::Duration::from_secs(delay));
            let head = format!("200 OK\r\nContent-Type: {}", pkgpod_oci::OCI_MANIFEST);
            reply(c, &head, &manifest(m));
        });
        (format!("{up}x"), asked)
    }

    /// Tag 1.0 of proxy `r`'s image app, as it is served to an anonymous
    /// caller: the digest.
    async fn tag(app: &Arc<crate::App>, r: &RepoInfo) -> String {
        let path = format!("/v2/{}/app/manifests/1.0", r.name);
        let rest: Vec<String> = path[4..].split('/').map(String::from).collect();
        let req = http::Request::get(path)
            .body(pkgpod_proto::body::empty())
            .unwrap();
        let caller = crate::protocols::who(app, &crate::auth::Caller::anonymous());
        let names = app.routes().unwrap();
        let resp = handle(app.clone(), caller, "localhost", names, &rest, req)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.headers()["docker-content-digest"]
            .to_str()
            .unwrap()
            .to_string()
    }

    /// What proxy `r` answers an anonymous GET of `/v2/<r>/<rest>`: its
    /// status, and its error's code and words.
    async fn ask(app: &Arc<crate::App>, r: &RepoInfo, rest: &str) -> (u16, String, String) {
        let path = format!("/v2/{}/{rest}", r.name);
        let segs: Vec<String> = path[4..].split('/').map(String::from).collect();
        let req = http::Request::get(path)
            .body(pkgpod_proto::body::empty())
            .unwrap();
        let caller = crate::protocols::who(app, &crate::auth::Caller::anonymous());
        let names = app.routes().unwrap();
        let resp = handle(app.clone(), caller, "localhost", names, &segs, req)
            .await
            .unwrap();
        let st = resp.status().as_u16();
        let b = pkgpod_proto::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap_or_default();
        let e = |k: &str| v["errors"][0][k].as_str().unwrap_or("").to_string();
        (st, e("code"), e("message"))
    }

    /// What an OCI proxy's upstream could not give is logged, and why: a
    /// manifest's as a blob's (it was a 404 that said nothing). Its
    /// client is told only that the upstream could not be asked.
    #[tokio::test]
    async fn oci_upstream_failures_are_logged_with_why() {
        use crate::serving::proxy::tests::{Warned, app, proxy_repo, reply, stub};
        use tracing_subscriber::layer::SubscriberExt;
        let w = Warned::default();
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(w.clone()));
        let (_d, app) = app();
        let up = stub(|_, _, c| reply(c, "503 Service Unavailable", b""));
        let r = proxy_repo(&app, "olog", "oci", &format!("{up}x"));
        let failed = "the proxy's upstream could not be asked".to_string();
        let said = ask(&app, &r, "app/manifests/1.0").await;
        assert_eq!(said, (502, "UNKNOWN".into(), failed));
        let got: Vec<String> =
            w.0.lock()
                .unwrap()
                .iter()
                .filter(|m| m.starts_with("olog: "))
                .cloned()
                .collect();
        let why = format!("app/manifests/1.0: {up}v2/x/app/manifests/1.0: 503 Service Unavailable");
        let why = format!(
            "olog: its upstream could not be asked: {}",
            why.escape_debug()
        );
        assert_eq!(got, [why]);
    }

    fn digest(m: &[u8]) -> String {
        format!("sha256:{}", Digest::of(m).hex())
    }

    /// Requests for a tag while it is fetched again share that fetch:
    /// each would hold a thread and a connection while the registry is
    /// slow, for as long as its client lets it.
    #[tokio::test(flavor = "multi_thread")]
    async fn requests_for_a_tag_share_one_fetch() {
        use crate::serving::proxy::tests::{app, proxy_repo};
        let (_d, app) = app();
        let (up, asked) = registry(|n| if n == 1 { (0, '0') } else { (8, '1') });
        let r = proxy_repo(&app, "oci-shared", "oci", &up);
        assert_eq!(tag(&app, &r).await, digest(&manifest('0')));
        let all: Vec<_> = (0..10)
            .map(|_| {
                let (app, r) = (app.clone(), r.clone());
                tokio::spawn(async move { tag(&app, &r).await })
            })
            .collect();
        for a in all {
            assert_eq!(a.await.unwrap(), digest(&manifest('0')));
        }
        assert_eq!(*asked.lock().unwrap(), [1, 2]);
    }

    /// A request that goes away while its tag is fetched leaves the fetch
    /// to be kept; one made meanwhile waits for it rather than ask itself,
    /// so what it would be sent is not replaced by the earlier answer when
    /// that comes (later, and older).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_tag_fetched_for_no_one_does_not_replace_a_newer_one() {
        use crate::serving::proxy::tests::{app, proxy_repo};
        use std::time::Duration;
        let (_d, app) = app();
        let (up, asked) = registry(|n| match n {
            1 => (0, '0'),
            2 => (10, '1'),
            _ => (0, '2'),
        });
        let r = proxy_repo(&app, "oci-gone", "oci", &up);
        tag(&app, &r).await;
        // Its client gives up at 2 s.
        assert!(
            tokio::time::timeout(Duration::from_secs(2), tag(&app, &r))
                .await
                .is_err()
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(tag(&app, &r).await, digest(&manifest('0')));
        let t = std::time::Instant::now();
        while app.oci.fetching(&r.name) {
            assert!(t.elapsed() < Duration::from_secs(20), "the fetch goes on");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let (app2, name) = (app.clone(), r.name.clone());
        let kept =
            tokio::task::spawn_blocking(move || app2.engine.cache_get(&name, "app/manifests/1.0"))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        assert_eq!(*asked.lock().unwrap(), [1, 2]);
        assert_eq!(
            format!("sha256:{}", kept.sha256.unwrap().hex()),
            digest(&manifest('1'))
        );
    }
}
