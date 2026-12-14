// SPDX-License-Identifier: AGPL-3.0-only

//! The OCI registry's side in the server: its protocol is pkgpod-oci's
//! ([`pkgpod_oci::protocol`]); here are what the server lends it (the
//! App as its [`Host`], the routes' names, the proxies' upstream
//! registries, which its fetch coordinator asks) and which requests are
//! its.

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

pub use pkgpod_oci::protocol::{Host, Names, State, handle, pin_closure};
pub(crate) use upstream::Upstreams;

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

/// Records, in `tx` (the transaction that ends it), what held change
/// `h` of repository `repo` (by id), ended unreleased (rejected, or
/// past its time), alone brought to it, where it is an OCI registry
/// ([`pkgpod_oci::protocol::brought_alone`], as its tree and its other
/// held changes are now, which its lock keeps): none of it is served by
/// its digest until it is pushed again. Another format's: nothing.
/// Where what it reads cannot be read, an error, which undoes the end.
pub(crate) fn held_ended(
    app: &App,
    tx: &rusqlite::Transaction,
    repo: i64,
    h: &pkgpod_engine::held::Held,
) -> pkgpod_engine::Result<()> {
    use pkgpod_oci::protocol::{brought_alone, rejected_key, rejected_of};
    use rusqlite::OptionalExtension;
    let found: Option<(String, String)> = tx
        .query_row(
            "SELECT name, format FROM repos WHERE id = ?1",
            [repo],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((name, "oci")) = found.as_ref().map(|(n, f)| (n, f.as_str())) else {
        return Ok(());
    };
    let r = app.engine.repo(name)?;
    let leaves = match app.engine.current(&r)? {
        Some(v) => app.engine.objects().walk(&v.root, "")?,
        None => Vec::new(),
    };
    // Read as committed: its own row, deleted in `tx`, is still there.
    let others = app.engine.held_changes(repo)?;
    let others: Vec<&[pkgpod_engine::Change]> = others
        .iter()
        .filter(|o| o.id != h.id)
        .map(|o| o.changes.as_slice())
        .collect();
    // What it refuses already: a manifest of those names nothing served.
    let rejected: std::collections::HashSet<pkgpod_base::Digest> = tx
        .prepare_cached(
            "SELECT key FROM format_state
             WHERE repo = ?1 AND format = 'oci' AND key LIKE 'rejected/%'",
        )?
        .query_map([repo], |r| r.get::<_, String>(0))?
        .filter_map(|k| rejected_of(&k.ok()?))
        .collect();
    let mut put = tx.prepare_cached(
        "INSERT OR REPLACE INTO format_state (format, repo, key, value, created, expires)
         VALUES ('oci', ?1, ?2, x'', ?3, NULL)",
    )?;
    let now = pkgpod_base::now();
    for d in brought_alone(&h.changes, &leaves, &others, &rejected) {
        put.execute(rusqlite::params![repo, rejected_key(&d), now])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use http::StatusCode;
    use pkgpod_base::Digest;
    use pkgpod_engine::RepoInfo;

    use super::*;
    use crate::serving::proxy::tests::Logged;

    fn segs(s: &str) -> Vec<String> {
        s.split('/').map(String::from).collect()
    }

    /// A table of `routes` (address, repository) and repositories
    /// without addresses, of which `oci` are OCI's.
    fn table(routes: &[(&str, &str)], unrouted: &[&str], oci: &[&str]) -> crate::routes::Table {
        let mut t = crate::routes::Table::default();
        for (u, repo) in routes {
            let at = crate::routes::ServedAt::parse(u, repo).unwrap();
            t.routes.push(at);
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

    /// A public OCI proxy `name` of `upstream` whose tags are old at
    /// once, its address a server admin's (the stand-ins are on the
    /// loopback).
    fn oci_proxy(app: &crate::App, name: &str, upstream: &str) -> RepoInfo {
        let n = pkgpod_engine::NewRepo {
            name: name.into(),
            format: "oci".into(),
            kind: pkgpod_engine::Kind::Proxy,
            storage: None,
            settings: serde_json::json!({
                "upstream": upstream, "metadata_minutes": 0, "visibility": "public"
            }),
        };
        app.engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap()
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

    /// `m` of `/v2/<r>/<rest>` from proxy `r`, as an anonymous caller
    /// asks it.
    async fn send(
        app: &Arc<crate::App>,
        r: &RepoInfo,
        m: http::Method,
        rest: &str,
    ) -> http::Response<pkgpod_proto::body::Body> {
        let path = format!("/v2/{}/{rest}", r.name);
        let segs: Vec<String> = path[4..].split('/').map(String::from).collect();
        let req = http::Request::builder()
            .method(m)
            .uri(path)
            .body(pkgpod_proto::body::empty())
            .unwrap();
        let caller = crate::protocols::who(app, &crate::auth::Caller::anonymous());
        let names = app.routes().unwrap();
        handle(app.clone(), caller, "localhost", names, &segs, req)
            .await
            .unwrap()
    }

    /// Tag 1.0 of proxy `r`'s image app, as it is served to an anonymous
    /// caller: the digest.
    async fn tag(app: &Arc<crate::App>, r: &RepoInfo) -> String {
        let resp = send(app, r, http::Method::GET, "app/manifests/1.0").await;
        assert_eq!(resp.status(), StatusCode::OK);
        resp.headers()["docker-content-digest"]
            .to_str()
            .unwrap()
            .to_string()
    }

    /// What proxy `r` answers an anonymous GET of `/v2/<r>/<rest>`: its
    /// status, and its error's code and words.
    async fn ask(app: &Arc<crate::App>, r: &RepoInfo, rest: &str) -> (u16, String, String) {
        let resp = send(app, r, http::Method::GET, rest).await;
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
        use crate::serving::proxy::tests::{Warned, app, reply, stub};
        use tracing_subscriber::layer::SubscriberExt;
        let w = Warned::default();
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(w.clone()));
        let (_d, app) = app();
        let up = stub(|_, _, c| reply(c, "503 Service Unavailable", b""));
        let r = oci_proxy(&app, "olog", &format!("{up}x"));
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

    /// What proxy `r` keeps at `path` now.
    async fn kept(app: &Arc<crate::App>, r: &RepoInfo, path: &str) -> Option<String> {
        let (app2, id, path) = (app.clone(), r.id, path.to_string());
        pkgpod_proto::client::spawn_blocking(move || {
            crate::fetch::live_row(&app2.engine, id, &path)
        })
        .await
        .unwrap()
        .unwrap()
        .and_then(|row| row.sha256)
        .map(|sha| format!("sha256:{}", sha.hex()))
    }

    /// What proxy `r` keeps at `path` once its fetch kept it: a blob's
    /// client has it whole before it is stored. None after 10 s.
    async fn kept_soon(app: &Arc<crate::App>, r: &RepoInfo, path: &str) -> Option<String> {
        let t = std::time::Instant::now();
        loop {
            let k = kept(app, r, path).await;
            if k.is_some() || t.elapsed() > std::time::Duration::from_secs(10) {
                return k;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    /// Requests for a tag while it is fetched again share that fetch:
    /// each would hold a connection while the registry is slow. Each is
    /// answered with what is kept once it waited a while.
    #[tokio::test(flavor = "multi_thread")]
    async fn requests_for_a_tag_share_one_fetch() {
        use crate::serving::proxy::tests::app;
        let (_d, app) = app();
        let (up, asked) = registry(|n| if n == 1 { (0, '0') } else { (8, '1') });
        let r = oci_proxy(&app, "oci-shared", &up);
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
    /// to be kept; one made meanwhile follows it rather than ask itself,
    /// so what it would be sent is not replaced by the earlier answer when
    /// that comes (later, and older).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_tag_fetched_for_no_one_does_not_replace_a_newer_one() {
        use crate::serving::proxy::tests::app;
        use std::time::Duration;
        let (_d, app) = app();
        let (up, asked) = registry(|n| match n {
            1 => (0, '0'),
            2 => (10, '1'),
            _ => (0, '2'),
        });
        let r = oci_proxy(&app, "oci-gone", &up);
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
        let want = digest(&manifest('1'));
        while kept(&app, &r, "app/manifests/1.0").await.as_ref() != Some(&want) {
            assert!(t.elapsed() < Duration::from_secs(20), "the fetch goes on");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(*asked.lock().unwrap(), [1, 2]);
    }

    /// A tag kept as not there is still not there while the upstream
    /// does not answer: in a few seconds, as what is kept is, where the
    /// request waited for the upstream's minute.
    #[tokio::test(flavor = "multi_thread")]
    async fn oci_fetch_a_tag_kept_as_not_there_is_so_while_the_upstream_hangs() {
        use crate::serving::proxy::tests::{app, reply, stub};
        let (_d, app) = app();
        let up = stub(|n, _, c| {
            if n > 1 {
                std::thread::sleep(std::time::Duration::from_secs(30));
            }
            reply(
                c,
                "404 Not Found",
                br#"{"errors":[{"code":"MANIFEST_UNKNOWN"}]}"#,
            );
        });
        let r = oci_proxy(&app, "ohang", &format!("{up}x"));
        assert_eq!(ask(&app, &r, "app/manifests/1.0").await.0, 404);
        let t = std::time::Instant::now();
        let said = ask(&app, &r, "app/manifests/1.0").await;
        assert_eq!((said.0, said.1.as_str()), (404, "MANIFEST_UNKNOWN"));
        assert!(
            t.elapsed() < std::time::Duration::from_secs(15),
            "{:?}",
            t.elapsed()
        );
    }

    /// What a stand-in registry was asked: each request's method and
    /// path.
    type Asked = Arc<Mutex<Vec<String>>>;

    /// A stand-in registry that has blob `body` of image `x/app`: a GET
    /// is sent its first half, then the rest once `go` is told (or at
    /// once if not given); a HEAD its length.
    fn blob_registry(body: Vec<u8>, go: Option<std::sync::mpsc::Receiver<()>>) -> (String, Asked) {
        use std::io::{BufRead, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let up = format!("http://{}/x", l.local_addr().unwrap());
        let asked = Asked::default();
        let asked2 = asked.clone();
        let go = Arc::new(Mutex::new(go));
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let (asked, body, go) = (asked2.clone(), body.clone(), go.clone());
                std::thread::spawn(move || {
                    let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                    let mut line = String::new();
                    let _ = r.read_line(&mut line);
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).is_err() || h.trim().is_empty() {
                            break;
                        }
                    }
                    let mut it = line.split_whitespace();
                    let (m, path) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
                    asked.lock().unwrap().push(format!("{m} {path}"));
                    if !path.starts_with("/v2/x/app/blobs/") {
                        let _ = write!(c, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                        return;
                    }
                    let _ = write!(
                        c,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    if m == "HEAD" {
                        return;
                    }
                    let half = body.len() / 2;
                    let _ = c.write_all(&body[..half]);
                    let _ = c.flush();
                    if let Some(go) = go.lock().unwrap().take() {
                        let _ = go.recv_timeout(std::time::Duration::from_secs(20));
                    }
                    let _ = c.write_all(&body[half..]);
                });
            }
        });
        (up, asked)
    }

    /// A HEAD of a blob the proxy does not keep asks its upstream for
    /// the blob's HEAD alone, and keeps nothing: its length and digest
    /// are answered. The GET then fetches it.
    #[tokio::test(flavor = "multi_thread")]
    async fn oci_fetch_a_head_of_a_blob_not_kept_asks_only_its_head() {
        use crate::serving::proxy::tests::app;
        let (_d, app) = app();
        let layer = b"hello acme layer".to_vec();
        let d = digest(&layer);
        let (up, asked) = blob_registry(layer.clone(), None);
        let r = oci_proxy(&app, "ohead", &up);
        let p = format!("app/blobs/{d}");
        let resp = send(&app, &r, http::Method::HEAD, &p).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let h = resp.headers();
        assert_eq!(h["content-length"], layer.len().to_string().as_str());
        assert_eq!(h["docker-content-digest"], d.as_str());
        assert_eq!(
            *asked.lock().unwrap(),
            [format!("HEAD /v2/x/app/blobs/{d}")]
        );
        assert_eq!(kept(&app, &r, &p).await, None);
        let resp = send(&app, &r, http::Method::GET, &p).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let b = pkgpod_proto::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        assert_eq!(b.as_ref(), layer.as_slice());
        assert_eq!(asked.lock().unwrap().len(), 2);
        assert_eq!(kept_soon(&app, &r, &p).await, Some(d));
    }

    /// A blob not kept is sent to its client as it arrives, not once it
    /// is all there: the client has its first half while the upstream
    /// holds back the rest. Then it is kept.
    #[tokio::test(flavor = "multi_thread")]
    async fn oci_fetch_a_blob_streams_to_its_client() {
        use crate::serving::proxy::tests::app;
        use futures_util::StreamExt;
        let (_d, app) = app();
        let layer: Vec<u8> = (0..(1u32 << 20)).map(|i| (i % 251) as u8).collect();
        let d = digest(&layer);
        let (go, wait) = std::sync::mpsc::channel();
        let (up, _) = blob_registry(layer.clone(), Some(wait));
        let r = oci_proxy(&app, "ostream", &up);
        let p = format!("app/blobs/{d}");
        let resp = send(&app, &r, http::Method::GET, &p).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut body = axum::body::Body::new(resp.into_body()).into_data_stream();
        let mut got = Vec::new();
        let half = layer.len() / 2;
        // The last chunk written is held back until the blob is whole
        // and of its digest.
        while got.len() < half / 2 {
            let b = tokio::time::timeout(std::time::Duration::from_secs(10), body.next())
                .await
                .expect("the first half, before the rest is sent")
                .unwrap()
                .unwrap();
            got.extend_from_slice(&b);
        }
        go.send(()).unwrap();
        while let Some(b) = body.next().await {
            got.extend_from_slice(&b.unwrap());
        }
        assert_eq!(got, layer);
        let t = std::time::Instant::now();
        while kept(&app, &r, &p).await.is_none() {
            assert!(t.elapsed() < std::time::Duration::from_secs(10));
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    /// A range of a blob not kept yet is answered from its fetch, once
    /// its bytes are in (206, as of a blob kept), not with the whole
    /// blob; one the request cannot have is the whole blob.
    #[tokio::test(flavor = "multi_thread")]
    async fn oci_fetch_a_range_of_a_blob_not_kept_is_answered_from_its_fetch() {
        use crate::serving::proxy::tests::app;
        use futures_util::StreamExt;
        let (_d, app) = app();
        let layer: Vec<u8> = (0..200u8).collect();
        let d = digest(&layer);
        let (up, asked) = blob_registry(layer.clone(), None);
        let r = oci_proxy(&app, "orange", &up);
        let get = |range: &str| {
            let (app, r) = (app.clone(), r.clone());
            let range = range.to_string();
            let path = format!("/v2/{}/app/blobs/{d}", r.name);
            async move {
                let segs: Vec<String> = path[4..].split('/').map(String::from).collect();
                let req = http::Request::get(path)
                    .header(http::header::RANGE, range)
                    .body(pkgpod_proto::body::empty())
                    .unwrap();
                let caller = crate::protocols::who(&app, &crate::auth::Caller::anonymous());
                let names = app.routes().unwrap();
                let resp = handle(app.clone(), caller, "localhost", names, &segs, req)
                    .await
                    .unwrap();
                let st = resp.status().as_u16();
                let cr = resp
                    .headers()
                    .get(http::header::CONTENT_RANGE)
                    .map(|v| v.to_str().unwrap().to_string());
                let mut b = axum::body::Body::new(resp.into_body()).into_data_stream();
                let mut got = Vec::new();
                while let Some(c) = b.next().await {
                    got.extend_from_slice(&c.unwrap());
                }
                (st, cr, got)
            }
        };
        let (st, cr, got) = get("bytes=100-149").await;
        assert_eq!((st, cr.as_deref()), (206, Some("bytes 100-149/200")));
        assert_eq!(got, &layer[100..150]);
        assert_eq!(asked.lock().unwrap().len(), 1);
        // From the fetch or, once kept, as a blob kept is served.
        let (st, cr, got) = get("bytes=-10").await;
        assert_eq!((st, cr.as_deref()), (206, Some("bytes 190-199/200")));
        assert_eq!(got, &layer[190..]);
        assert_eq!(asked.lock().unwrap().len(), 1);
        let p = format!("app/blobs/{d}");
        assert_eq!(kept_soon(&app, &r, &p).await, Some(d.clone()));
        // Not kept, a range past its end: the whole blob.
        oci_proxy(&app, "orange2", &up);
        assert_eq!(one_past(&app, "orange2", &d).await, layer);
    }

    /// The body proxy `name` answers a GET of blob `d` of image app
    /// with a range past its end (200 bytes).
    async fn one_past(app: &Arc<crate::App>, name: &str, d: &str) -> Vec<u8> {
        use futures_util::StreamExt;
        let path = format!("/v2/{name}/app/blobs/{d}");
        let segs: Vec<String> = path[4..].split('/').map(String::from).collect();
        let req = http::Request::get(path)
            .header(http::header::RANGE, "bytes=500-")
            .body(pkgpod_proto::body::empty())
            .unwrap();
        let caller = crate::protocols::who(app, &crate::auth::Caller::anonymous());
        let names = app.routes().unwrap();
        let resp = handle(app.clone(), caller, "localhost", names, &segs, req)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let mut b = axum::body::Body::new(resp.into_body()).into_data_stream();
        let mut got = Vec::new();
        while let Some(c) = b.next().await {
            got.extend_from_slice(&c.unwrap());
        }
        got
    }

    /// A stand-in registry whose blobs of image `x/app` `blob` answers,
    /// its whole reply from the status line on; nothing else is there.
    fn blob_stub(blob: impl Fn(&mut std::net::TcpStream) + Send + Sync + 'static) -> String {
        use crate::serving::proxy::tests::{reply, stub};
        let up = stub(move |_, path, c| {
            if path.starts_with("/v2/x/app/blobs/") {
                blob(c);
            } else {
                reply(c, "404 Not Found", b"");
            }
        });
        format!("{up}x")
    }

    /// What a client of proxy `r` reads of a GET of `/v2/<r>/<rest>`:
    /// the status, the length the answer says, the bytes it had, and
    /// whether the body ended in an error.
    async fn read_all(
        app: &Arc<crate::App>,
        r: &RepoInfo,
        rest: &str,
    ) -> (u16, Option<String>, Vec<u8>, bool) {
        use futures_util::StreamExt;
        let resp = send(app, r, http::Method::GET, rest).await;
        let st = resp.status().as_u16();
        let len = resp
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .map(|v| v.to_str().unwrap().to_string());
        let mut body = axum::body::Body::new(resp.into_body()).into_data_stream();
        let mut got = Vec::new();
        let read = tokio::time::timeout(std::time::Duration::from_secs(30), async {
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

    /// A layer of 256 KiB, and its digest.
    fn layer() -> (Vec<u8>, String) {
        let layer: Vec<u8> = (0..(256u32 << 10)).map(|i| (i % 251) as u8).collect();
        let d = digest(&layer);
        (layer, d)
    }

    /// A blob its upstream cuts off (the connection closed short of the
    /// length it said) cuts its client's answer off before its end, and
    /// the server's log says so each time: the proxy, what was asked of
    /// which upstream, how far it came, and why, with where the bytes
    /// came from. Nothing is kept.
    #[tokio::test(flavor = "multi_thread")]
    async fn oci_fetch_a_blob_its_upstream_cuts_off_is_logged() {
        use crate::serving::proxy::tests::app;
        use std::io::Write;
        let log = Logged::default();
        let _on = log.on();
        let (_d, app) = app();
        let (body, d) = layer();
        let n = body.len();
        let up = blob_stub(move |c| {
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n"
            );
            let _ = c.write_all(&body[..n / 2]);
        });
        let r = oci_proxy(&app, "ocut", &up);
        let p = format!("app/blobs/{d}");
        let (st, len, got, broke) = read_all(&app, &r, &p).await;
        assert_eq!((st, len), (200, Some(n.to_string())));
        assert!(
            broke && got.len() <= n / 2,
            "{} bytes, cut: {broke}",
            got.len()
        );
        let lines = log.of("ocut: ");
        assert_eq!(lines.len(), 1, "{lines:?}");
        let (level, line) = &lines[0];
        assert_eq!(*level, tracing::Level::WARN);
        let origin = up.trim_end_matches("/x");
        let want = format!(
            "ocut: GET {p} from {up}: the answer ended after {} of {n} bytes: {p}: from {origin}: ",
            got.len()
        );
        assert!(line.starts_with(&want), "{line}");
        assert_eq!(kept(&app, &r, &p).await, None);
    }

    /// A blob sent chunked, with no length, and cut off before its last
    /// chunk: its client's answer, of no length either, ends in an
    /// error, and the log says how far it came.
    #[tokio::test(flavor = "multi_thread")]
    async fn oci_fetch_a_chunked_blob_cut_off_is_logged() {
        use crate::serving::proxy::tests::app;
        use std::io::Write;
        let log = Logged::default();
        let _on = log.on();
        let (_d, app) = app();
        let (body, d) = layer();
        let up = blob_stub(move |c| {
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            );
            for piece in body[..body.len() / 2].chunks(32 << 10) {
                let _ = write!(c, "{:x}\r\n", piece.len());
                let _ = c.write_all(piece);
                let _ = write!(c, "\r\n");
            }
        });
        let r = oci_proxy(&app, "ochunk", &up);
        let p = format!("app/blobs/{d}");
        let (st, len, got, broke) = read_all(&app, &r, &p).await;
        assert_eq!((st, len), (200, None));
        assert!(broke, "{} bytes", got.len());
        let lines = log.of("ochunk: ");
        assert_eq!(lines.len(), 1, "{lines:?}");
        let want = format!(
            "ochunk: GET {p} from {up}: the answer ended after {} bytes: {p}: ",
            got.len()
        );
        assert_eq!(lines[0].0, tracing::Level::WARN);
        assert!(lines[0].1.starts_with(&want), "{}", lines[0].1);
        assert_eq!(kept(&app, &r, &p).await, None);
    }

    /// A registry that sends its blobs from a CDN (a redirect to another
    /// origin), slowly and chunked with no length: the client has the
    /// whole blob, of no length said, and nothing is logged; it is kept.
    #[tokio::test(flavor = "multi_thread")]
    async fn oci_fetch_a_blob_from_a_slow_chunked_cdn_is_whole() {
        use crate::serving::proxy::tests::{app, reply, stub};
        use std::io::Write;
        let log = Logged::default();
        let _on = log.on();
        let (_d, app) = app();
        let (body, d) = layer();
        let cdn = stub(move |_, path, c| {
            if path != "/cdn/blob" {
                return reply(c, "404 Not Found", b"");
            }
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            );
            for piece in body.chunks(16 << 10) {
                let _ = write!(c, "{:x}\r\n", piece.len());
                let _ = c.write_all(piece);
                let _ = write!(c, "\r\n");
                let _ = c.flush();
                std::thread::sleep(std::time::Duration::from_millis(30));
            }
            let _ = write!(c, "0\r\n\r\n");
        });
        let up = blob_stub(move |c| {
            let to = format!("307 Temporary Redirect\r\nLocation: {cdn}cdn/blob");
            reply(c, &to, b"");
        });
        let r = oci_proxy(&app, "ocdn", &up);
        let p = format!("app/blobs/{d}");
        let (whole, _) = layer();
        let (st, len, got, broke) = read_all(&app, &r, &p).await;
        assert_eq!((st, len, broke), (200, None, false));
        assert!(got == whole, "{} bytes", got.len());
        assert_eq!(log.of("ocdn: "), []);
        assert_eq!(kept_soon(&app, &r, &p).await, Some(d));
    }

    /// A blob fetched as it is sent is sent whole once it is all there
    /// and of its digest, before it is stored: a slow database (its one
    /// writer held here) leaves its client no wait for its last bytes.
    /// A client that has it and asks again meanwhile follows the fetch,
    /// and is told it has it (304). It is kept once the database lets
    /// it.
    #[tokio::test(flavor = "multi_thread")]
    async fn oci_fetch_a_blob_is_sent_whole_before_it_is_stored() {
        use crate::serving::proxy::tests::app;
        use std::io::Write;
        let (_d, app) = app();
        let (body, d) = layer();
        let n = body.len();
        let up = blob_stub(move |c| {
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n"
            );
            let _ = c.write_all(&body);
        });
        let r = oci_proxy(&app, "oslowdb", &up);
        let p = format!("app/blobs/{d}");
        // The database's writer, held until told.
        let (held, hold) = std::sync::mpsc::channel::<()>();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let db = app.engine.db().clone();
        let writer = std::thread::spawn(move || {
            db.write(|_| -> Result<(), rusqlite::Error> {
                held.send(()).unwrap();
                let _ = wait.recv_timeout(std::time::Duration::from_secs(60));
                Ok(())
            })
            .unwrap();
        });
        hold.recv().unwrap();
        let (whole, _) = layer();
        let (st, len, got, broke) = read_all(&app, &r, &p).await;
        assert_eq!((st, len, broke), (200, Some(n.to_string()), false));
        assert!(got == whole, "{} bytes", got.len());
        assert_eq!(kept(&app, &r, &p).await, None, "kept with its writer held");
        let path = format!("/v2/oslowdb/{p}");
        let segs: Vec<String> = path[4..].split('/').map(String::from).collect();
        let etag = format!("\"{}\"", d.trim_start_matches("sha256:"));
        let req = http::Request::get(path)
            .header(http::header::IF_NONE_MATCH, etag.as_str())
            .body(pkgpod_proto::body::empty())
            .unwrap();
        let caller = crate::protocols::who(&app, &crate::auth::Caller::anonymous());
        let names = app.routes().unwrap();
        let resp = handle(app.clone(), caller, "localhost", names, &segs, req)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(resp.headers()["etag"], etag.as_str());
        assert_eq!(app.fetch.census().flights, 1, "its fetch ended");
        go.send(()).unwrap();
        writer.join().unwrap();
        assert_eq!(kept_soon(&app, &r, &p).await, Some(d));
    }

    /// A blob not of its digest is cut off before its last bytes, though
    /// it is sent as it comes: its client never takes it as whole. The
    /// log says why; nothing is kept.
    #[tokio::test(flavor = "multi_thread")]
    async fn oci_fetch_a_blob_not_of_its_digest_is_cut_and_logged() {
        use crate::serving::proxy::tests::app;
        use std::io::Write;
        let log = Logged::default();
        let _on = log.on();
        let (_d, app) = app();
        let (body, _) = layer();
        let d = digest(b"hello");
        let n = body.len();
        let up = blob_stub(move |c| {
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n"
            );
            let _ = c.write_all(&body);
        });
        let r = oci_proxy(&app, "owrong", &up);
        let p = format!("app/blobs/{d}");
        let (st, len, got, broke) = read_all(&app, &r, &p).await;
        assert_eq!((st, len), (200, Some(n.to_string())));
        assert!(broke && got.len() < n, "{} bytes, cut: {broke}", got.len());
        let lines = log.of("owrong: ");
        assert_eq!(lines.len(), 1, "{lines:?}");
        let want = format!(
            "owrong: GET {p} from {up}: the answer ended after {} of {n} bytes: ",
            got.len()
        );
        assert_eq!(lines[0].0, tracing::Level::WARN);
        assert!(lines[0].1.starts_with(&want), "{}", lines[0].1);
        assert!(lines[0].1.contains("its digest is not"), "{}", lines[0].1);
        assert_eq!(kept(&app, &r, &p).await, None);
    }

    /// A client that leaves before the end of a blob it is sent as it
    /// comes is logged too (not as a warning: it is the client's doing,
    /// or of what is between it and the server), with how far it came;
    /// the fetch goes on, and the blob is kept.
    #[tokio::test(flavor = "multi_thread")]
    async fn oci_fetch_a_client_that_leaves_a_blob_is_logged() {
        use crate::serving::proxy::tests::app;
        use futures_util::StreamExt;
        use std::io::Write;
        let log = Logged::default();
        let _on = log.on();
        let (_d, app) = app();
        let body: Vec<u8> = (0..(1u32 << 20)).map(|i| (i % 251) as u8).collect();
        let (n, d) = (body.len(), digest(&body));
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let wait = Mutex::new(wait);
        let up = blob_stub(move |c| {
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n"
            );
            let _ = c.write_all(&body[..n / 2]);
            let _ = c.flush();
            let _ = wait
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(20));
            let _ = c.write_all(&body[n / 2..]);
        });
        let r = oci_proxy(&app, "oleft", &up);
        let p = format!("app/blobs/{d}");
        let resp = send(&app, &r, http::Method::GET, &p).await;
        let mut b = axum::body::Body::new(resp.into_body()).into_data_stream();
        let mut got = 0;
        while got < n / 4 {
            let c = tokio::time::timeout(std::time::Duration::from_secs(10), b.next())
                .await
                .expect("the first half")
                .unwrap()
                .unwrap();
            got += c.len();
        }
        drop(b);
        let lines = log.of("oleft: ");
        let want = format!("oleft: GET {p} from {up}: the client left after {got} of {n} bytes");
        assert_eq!(lines, [(tracing::Level::INFO, want)]);
        go.send(()).unwrap();
        let t = std::time::Instant::now();
        while kept(&app, &r, &p).await.is_none() {
            assert!(t.elapsed() < std::time::Duration::from_secs(20), "not kept");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(log.of("oleft: ").len(), 1);
    }

    /// A proxy's upstream client, its tokens with it, is one for the
    /// proxy and its upstream as it is: asked again, the same; for
    /// another proxy, or once the upstream changed (its generation) or
    /// its secret was set, another (A20).
    #[test]
    fn oci_fetch_tokens_are_kept_per_proxy_and_generation() {
        use crate::serving::proxy::tests::app;
        let (_d, app) = app();
        let a = oci_proxy(&app, "oa", "http://127.0.0.1:9/x");
        let b = oci_proxy(&app, "ob", "http://127.0.0.1:9/x");
        let of = |id| {
            let (g, up, _) = app.oci_upstreams.of(&app, id).unwrap();
            (g, Arc::as_ptr(&up) as *const ())
        };
        let first = of(a.id);
        assert_eq!(first.0, 0);
        assert_eq!(of(a.id), first);
        assert_ne!(of(b.id).1, first.1);
        app.engine
            .update_settings(
                "oa",
                &serde_json::json!({"upstream": "http://127.0.0.1:8/x"}),
            )
            .unwrap();
        let moved = of(a.id);
        assert_eq!(moved.0, 1);
        assert_ne!(moved.1, first.1);
        let origin = pkgpod_base::addr::Address::parse(
            "http://127.0.0.1:8/x",
            pkgpod_base::addr::Use::ProxyUpstream { format: "oci" },
        )
        .unwrap()
        .origin()
        .unwrap();
        let secret = crate::auth::seal::Secret::new(
            pkgpod_engine::secrets::SecretKind::Basic,
            Some("hello"),
            "acme",
        )
        .unwrap();
        app.set_upstream_secret(a.id, &origin, &secret, "test")
            .unwrap();
        let logged_in = of(a.id);
        assert_eq!(logged_in.0, 1);
        assert_ne!(logged_in.1, moved.1);
        assert_eq!(of(a.id), logged_in);
    }

    /// An OCI proxy's fallbacks are registries asked as its upstream is,
    /// in their order, named by their address: made again as they
    /// change, and the generation of its upstream is not changed by them.
    #[test]
    fn fallback_an_oci_proxy_s_registries_follow_its_settings() {
        use crate::serving::proxy::tests::app;
        let (_d, app) = app();
        let a = oci_proxy(&app, "oa", "http://127.0.0.1:9/x");
        let (_, up, none) = app.oci_upstreams.of(&app, a.id).unwrap();
        assert!(none.is_empty());
        app.engine
            .update_settings(
                "oa",
                &serde_json::json!({"fallbacks": ["http://127.0.0.1:8/y", "127.0.0.1:7"]}),
            )
            .unwrap();
        let (g, again, fallbacks) = app.oci_upstreams.of(&app, a.id).unwrap();
        assert_eq!(g, 0);
        assert!(!Arc::ptr_eq(&up, &again), "not made again");
        let names: Vec<&str> = fallbacks.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["http://127.0.0.1:8/y", "https://127.0.0.1:7"]);
        assert!(
            fallbacks
                .iter()
                .all(|f| matches!(f.from, pkgpod_proto::fetch::From::Via(_)))
        );
    }

    /// `m` of `/v2/imgs/<rest>` as `who` (anonymous where none), with
    /// `body` of type `ct`: the status, the headers, and the body's
    /// error code and words.
    async fn imgs(
        app: &Arc<crate::App>,
        who: Option<&crate::auth::Caller>,
        m: http::Method,
        rest: &str,
        (body, ct): (&[u8], &str),
    ) -> (u16, http::HeaderMap, String, String) {
        let path = format!("/v2/imgs/{rest}");
        let at = path.split('?').next().unwrap();
        let segs: Vec<String> = at[4..].split('/').map(String::from).collect();
        let mut req = http::Request::builder().method(m).uri(&path);
        if !ct.is_empty() {
            req = req.header("content-type", ct);
        }
        let req = req.body(pkgpod_proto::body::full(body.to_vec())).unwrap();
        let anon = crate::auth::Caller::anonymous();
        let caller = crate::protocols::who(app, who.unwrap_or(&anon));
        let names = app.routes().unwrap();
        let resp = handle(app.clone(), caller, "localhost", names, &segs, req)
            .await
            .unwrap();
        let (st, h) = (resp.status().as_u16(), resp.headers().clone());
        let b = pkgpod_proto::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap_or_default();
        let e = |k: &str| v["errors"][0][k].as_str().unwrap_or("").to_string();
        (st, h, e("code"), e("message"))
    }

    /// A push by tag that the repository's checks hold for review (here
    /// the scanner, which reads the image's config) is answered 201 as a
    /// push is, with the held change's id, and audited; its tag is not
    /// moved until it is released. A push by digest alone is checked as
    /// itself: a clean one is served at once, one whose config holds the
    /// token is held on its own, and taken into the held push of the
    /// index that names it. A manifest held changes alone name is
    /// refused by its digest to who may only read, 403 with the id (a
    /// HEAD 404), whether only held changes have it or a digest push put
    /// it in the tree (an index's child, which the held change keeps); a
    /// writer is answered as if it were not held, as it was pushed; one
    /// a served tag reaches is served. Released, the tag names the
    /// image. Rejected, what it alone brought is not here by its digest,
    /// to anyone (the children a digest push put and their configs, a
    /// GET and a HEAD alike), until it is pushed again; a config a served
    /// tag reaches is served.
    #[tokio::test]
    async fn oci_held_push_by_tag_is_201_and_waits_for_its_release() {
        use crate::serving::proxy::tests::app;
        let (_d, app) = app();
        let n = pkgpod_engine::NewRepo {
            name: "imgs".into(),
            format: "oci".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: None,
            settings: serde_json::json!({"visibility": "public"}),
        };
        let r = app
            .engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap();
        let admin = crate::auth::Caller {
            user: Some(crate::auth::User {
                id: 1,
                name: "admin".into(),
                admin: true,
                disabled: false,
                created: 0,
            }),
            scope: None,
        };
        let who = Some(&admin);
        // A GitLab token's shape, made of parts.
        let token = format!("{}{}", ["gl", "pat", "-"].concat(), "x1-_".repeat(5));
        let config = |env: &str| {
            format!(r#"{{"architecture":"amd64","os":"linux","config":{{"Env":["{env}"]}}}}"#)
        };
        let image = |cfg: &str| {
            format!(
                r#"{{"schemaVersion":2,"mediaType":"{}","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{cfg}","size":2}},"layers":[]}}"#,
                pkgpod_oci::OCI_MANIFEST
            )
        };
        let mt = (pkgpod_oci::OCI_MANIFEST, pkgpod_oci::OCI_INDEX);
        let mut cfgs = Vec::new();
        for env in [format!("TOKEN={token}"), "HELLO=1".to_string()] {
            let c = config(&env);
            let at = format!("app/blobs/uploads?digest={}", digest(c.as_bytes()));
            let up = imgs(&app, who, http::Method::POST, &at, (c.as_bytes(), "")).await;
            assert_eq!(up.0, 201, "{up:?}");
            cfgs.push(digest(c.as_bytes()));
        }
        let (secret, clean) = (image(&cfgs[0]), image(&cfgs[1]));
        let (ds, dc) = (digest(secret.as_bytes()), digest(clean.as_bytes()));
        let get = |rest: String| {
            let app = app.clone();
            async move {
                let (st, _, code, msg) =
                    imgs(&app, None, http::Method::GET, &rest, (b"", "")).await;
                (st, code, msg)
            }
        };
        let held_at = |id: i64| format!("is held for review; id {id}");

        // By tag: 201 as a push, the held change's id; the tag not moved,
        // the manifest refused by its digest.
        let put = imgs(
            &app,
            who,
            http::Method::PUT,
            "app/manifests/1.0",
            (secret.as_bytes(), mt.0),
        )
        .await;
        assert_eq!(put.0, 201, "{put:?}");
        let id: i64 = put.1["x-pkgpod-held"].to_str().unwrap().parse().unwrap();
        assert_eq!(
            put.1["location"],
            format!("/v2/imgs/app/manifests/{ds}").as_str()
        );
        assert_eq!(put.1["docker-content-digest"], ds.as_str());
        assert_eq!(get("app/manifests/1.0".into()).await.0, 404);
        let (st, code, msg) = get(format!("app/manifests/{ds}")).await;
        assert_eq!((st, code.as_str()), (403, "DENIED"), "{msg}");
        assert!(msg.ends_with(&held_at(id)), "{msg}");
        let audit = app.auth.audit_for(r.id, 10).unwrap();
        assert!(
            audit.iter().any(|a| a["action"] == "upload held"
                && a["detail"]
                    .as_str()
                    .unwrap()
                    .starts_with(&format!("held change {id}: "))),
            "{audit:?}"
        );

        // By digest alone: checked as itself. A clean one is served at
        // once; one whose config holds the token is held on its own.
        let put = imgs(
            &app,
            who,
            http::Method::PUT,
            &format!("app/manifests/{dc}"),
            (clean.as_bytes(), mt.0),
        )
        .await;
        assert_eq!(put.0, 201, "{put:?}");
        assert!(put.1.get("x-pkgpod-held").is_none());
        let child = digest(
            image(&cfgs[0])
                .replace("\"size\":2", "\"size\":3")
                .as_bytes(),
        );
        let body = image(&cfgs[0]).replace("\"size\":2", "\"size\":3");
        let put = imgs(
            &app,
            who,
            http::Method::PUT,
            &format!("app/manifests/{child}"),
            (body.as_bytes(), mt.0),
        )
        .await;
        assert_eq!(put.0, 201, "{put:?}");
        let id_c: i64 = put.1["x-pkgpod-held"].to_str().unwrap().parse().unwrap();
        let (st, _, msg) = get(format!("app/manifests/{child}")).await;
        assert_eq!(st, 403, "{msg}");
        assert!(msg.ends_with(&held_at(id_c)), "{msg}");

        // An index by tag: its child, held, taken into it and its config
        // read, held; the clean one, in the tree, kept and refused by its
        // digest until then.
        let index = format!(
            r#"{{"schemaVersion":2,"mediaType":"{}","manifests":[{{"mediaType":"{}","digest":"{child}","size":1}},{{"mediaType":"{}","digest":"{dc}","size":1}}]}}"#,
            mt.1, mt.0, mt.0
        );
        let di = digest(index.as_bytes());
        let put = imgs(
            &app,
            who,
            http::Method::PUT,
            "app/manifests/multi",
            (index.as_bytes(), mt.1),
        )
        .await;
        assert_eq!(put.0, 201, "{put:?}");
        let id2: i64 = put.1["x-pkgpod-held"].to_str().unwrap().parse().unwrap();
        let h = app.engine.held_one(id2).unwrap();
        let mut paths: Vec<&str> = h.changes.iter().map(|c| c.path.as_str()).collect();
        paths.sort();
        let m = |d: &str| format!("app/_manifests/{d}");
        let (mi, mc, mdc) = (m(&di), m(&child), m(&dc));
        let mut want = vec![mi.as_str(), mc.as_str(), mdc.as_str(), "app/_tags/multi"];
        want.sort();
        assert_eq!(paths, want);
        assert_eq!(h.items, [("app".to_string(), "multi".to_string())]);
        for (d, id) in [(&di, id2), (&child, id_c), (&dc, id2)] {
            let (st, _, msg) = get(format!("app/manifests/{d}")).await;
            assert_eq!(st, 403, "{d}: {msg}");
            assert!(msg.ends_with(&held_at(id)), "{msg}");
            let rest = format!("app/manifests/{d}");
            // A HEAD, which docker asks before it pushes (with no
            // credentials, of a public repository), is told it is not
            // here: a push again sends it again.
            let head = imgs(&app, None, http::Method::HEAD, &rest, (b"", "")).await;
            assert_eq!(head.0, 404, "{d}");
        }
        assert_eq!(get("app/manifests/multi".into()).await.0, 404);
        // Who may write is answered as if it were not held (a push reads
        // back what it sent): what a digest push put is there, and what
        // held changes alone have, as it was pushed.
        for d in [&child, &dc, &di] {
            let rest = format!("app/manifests/{d}");
            for m in [http::Method::GET, http::Method::HEAD] {
                let got = imgs(&app, who, m.clone(), &rest, (b"", "")).await;
                assert_eq!(got.0, 200, "{m} {d}");
            }
        }

        // Released: the tag names the image.
        let f = app.engine.format("oci").unwrap().clone();
        let changes = app.engine.held_one(id).unwrap().changes;
        let p = pkgpod_engine::held::pointers(&*f, &changes);
        let unrecorded = pkgpod_engine::held::unrecorded;
        let out = app
            .engine
            .release(id, "admin", p, None, &unrecorded)
            .unwrap();
        assert!(out.version.is_some());
        assert_eq!(get("app/manifests/1.0".into()).await.0, 200);
        assert_eq!(get(format!("app/manifests/{ds}")).await.0, 200);

        // Held again under another tag: what a served tag reaches is
        // served all along.
        let put = imgs(
            &app,
            who,
            http::Method::PUT,
            "app/manifests/latest",
            (secret.as_bytes(), mt.0),
        )
        .await;
        assert!(put.1.get("x-pkgpod-held").is_some(), "{put:?}");
        assert_eq!(get(format!("app/manifests/{ds}")).await.0, 200);
        assert_eq!(get("app/manifests/latest".into()).await.0, 404);

        // Rejected, as an admin does, with the child's own: the index
        // goes, and the children a digest push put and the clean config
        // are not here, to a reader or a writer; the secret config,
        // which the released tag reaches, is served.
        for id in [id2, id_c] {
            let at = axum::extract::Path(("imgs".to_string(), id));
            let (st, me) = (
                axum::extract::State(app.clone()),
                crate::api::Who(admin.clone()),
            );
            let said =
                crate::api::held::held_reject_confirmed(st, me, at, Default::default()).await;
            assert_eq!(said.unwrap().0["rejected"], id);
        }
        let blob = |d: &str| format!("app/blobs/{d}");
        let gone = [
            (format!("app/manifests/{di}"), "MANIFEST_UNKNOWN"),
            (format!("app/manifests/{child}"), "MANIFEST_UNKNOWN"),
            (format!("app/manifests/{dc}"), "MANIFEST_UNKNOWN"),
            (blob(&cfgs[1]), "BLOB_UNKNOWN"),
            (blob(&dc), "BLOB_UNKNOWN"),
        ];
        for (rest, code) in &gone {
            for (by, m) in [(None, http::Method::GET), (who, http::Method::GET)] {
                let got = imgs(&app, by, m, rest, (b"", "")).await;
                assert_eq!((got.0, got.2.as_str()), (404, *code), "{rest}");
            }
            let head = imgs(&app, None, http::Method::HEAD, rest, (b"", "")).await;
            assert_eq!(head.0, 404, "{rest}");
        }
        assert_eq!(get(blob(&cfgs[0])).await.0, 200);
        assert_eq!(get(format!("app/manifests/{ds}")).await.0, 200);

        // Pushed again: served again, the rest still not.
        let c = config("HELLO=1");
        let at = format!("app/blobs/uploads?digest={}", cfgs[1]);
        let up = imgs(&app, who, http::Method::POST, &at, (c.as_bytes(), "")).await;
        assert_eq!(up.0, 201, "{up:?}");
        assert_eq!(get(blob(&cfgs[1])).await.0, 200);
        let rest = format!("app/manifests/{dc}");
        assert_eq!(get(rest.clone()).await.0, 404);
        let put = imgs(
            &app,
            who,
            http::Method::PUT,
            &rest,
            (clean.as_bytes(), mt.0),
        )
        .await;
        assert_eq!(put.0, 201, "{put:?}");
        assert_eq!(get(rest).await.0, 200);
        assert_eq!(get(format!("app/manifests/{child}")).await.0, 404);
    }

    /// A held push past its time goes as a rejected one does: its
    /// config and the layer only it has are not here by their digest,
    /// to anyone; a layer an image a tag names shares is served.
    #[tokio::test]
    async fn oci_an_expired_held_push_is_not_here_by_its_digests() {
        use crate::serving::proxy::tests::app;
        let (_d, app) = app();
        let n = pkgpod_engine::NewRepo {
            name: "imgs".into(),
            format: "oci".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: None,
            settings: serde_json::json!({"visibility": "public"}),
        };
        app.engine
            .create_repo_as(n, "test", pkgpod_engine::Trust::Admin)
            .unwrap();
        let admin = crate::api::held::tests::admin();
        let who = Some(&admin);
        let up = |body: Vec<u8>| {
            let app = app.clone();
            async move {
                let at = format!("app/blobs/uploads?digest={}", digest(&body));
                let up = imgs(&app, who, http::Method::POST, &at, (&body, "")).await;
                assert_eq!(up.0, 201, "{up:?}");
                digest(&body)
            }
        };
        let manifest = |cfg: &str, layers: &[&str]| {
            let ls: Vec<String> = layers
                .iter()
                .map(|l| format!(r#"{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{l}","size":1}}"#))
                .collect();
            format!(
                r#"{{"schemaVersion":2,"mediaType":"{}","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{cfg}","size":2}},"layers":[{}]}}"#,
                pkgpod_oci::OCI_MANIFEST,
                ls.join(",")
            )
        };
        let put = |tag: &'static str, body: String| {
            let app = app.clone();
            async move {
                let at = format!("app/manifests/{tag}");
                let mt = pkgpod_oci::OCI_MANIFEST;
                imgs(&app, who, http::Method::PUT, &at, (body.as_bytes(), mt)).await
            }
        };
        let (shared, base_cfg) = (up(b"shared layer".to_vec()).await, up(b"{}".to_vec()).await);
        let base = put("base", manifest(&base_cfg, &[&shared])).await;
        assert!(base.1.get("x-pkgpod-held").is_none(), "{base:?}");
        // A GitLab token's shape, made of parts: the scanner holds it.
        let token = format!("{}{}", ["gl", "pat", "-"].concat(), "x1-_".repeat(5));
        let secret = format!(r#"{{"os":"linux","config":{{"Env":["TOKEN={token}"]}}}}"#);
        let (cfg, own) = (
            up(secret.into_bytes()).await,
            up(b"own layer".to_vec()).await,
        );
        let held = manifest(&cfg, &[&shared, &own]);
        let dm = digest(held.as_bytes());
        let got = put("1.0", held).await;
        assert!(got.1.get("x-pkgpod-held").is_some(), "{got:?}");

        let later = pkgpod_base::now() + 15 * 86_400;
        assert_eq!(
            crate::ops::held_expiry::expire(&app, later).unwrap().len(),
            1
        );
        let at = |d: &str| format!("app/blobs/{d}");
        for (rest, st) in [
            (at(&cfg), 404),
            (at(&own), 404),
            (format!("app/manifests/{dm}"), 404),
            (at(&shared), 200),
            (at(&base_cfg), 200),
        ] {
            for by in [None, who] {
                let got = imgs(&app, by, http::Method::GET, &rest, (b"", "")).await;
                assert_eq!(got.0, st, "{rest}: {got:?}");
            }
        }
    }
}
