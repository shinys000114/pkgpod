// SPDX-License-Identifier: AGPL-3.0-only

//! A proxy's registry: manifests and blobs fetched from its upstream, kept.

use super::*;

/// The proxy's size limit, after a new file.
pub(super) async fn shrink(app: &Arc<dyn Host>, r: &RepoInfo) {
    let max = (r
        .settings
        .get("max_mib")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0) as u64)
        << 20;
    if max > 0 {
        let (app2, name) = (app.clone(), r.name.clone());
        let _ = blocking(move || app2.engine().cache_shrink(&name, max)).await;
    }
}

pub(super) fn used(app: &Arc<dyn Host>, r: &RepoInfo, path: &str) {
    let (app2, name, path) = (app.clone(), r.name.clone(), path.to_string());
    tokio::spawn(async move {
        let _ = blocking(move || app2.engine().cache_used(&name, &path)).await;
    });
}

/// A cached manifest's pins go to what it names: an index's platform
/// manifests, a manifest's config and layers (these are shared, so
/// they carry no tag of their own).
pub fn pin_closure(app: &dyn Host, repo: &str, paths: &[String]) -> Vec<String> {
    let mut out: Vec<String> = paths.to_vec();
    let mut todo: Vec<String> = paths.to_vec();
    let Ok(r) = app.engine().repo(repo) else {
        return out;
    };
    while let Some(p) = todo.pop() {
        let Some((image, _)) = p.split_once("/manifests/") else {
            continue;
        };
        let image = image.to_string();
        let Ok(Some(row)) = app.engine().cache_get(repo, &p) else {
            continue;
        };
        let Some(sha) = row.sha256 else { continue };
        let Ok(body) = std::fs::read(r.store().path(&sha)) else {
            continue;
        };
        let Ok(v) = serde_json::from_slice::<Value>(&body) else {
            continue;
        };
        let mut found: Vec<(String, bool)> = Vec::new();
        if let Some(d) = v["config"]["digest"].as_str() {
            found.push((format!("{image}/blobs/{d}"), false));
        }
        for l in v["layers"].as_array().into_iter().flatten() {
            if let Some(d) = l["digest"].as_str() {
                found.push((format!("{image}/blobs/{d}"), false));
            }
        }
        for m in v["manifests"].as_array().into_iter().flatten() {
            if let Some(d) = m["digest"].as_str() {
                found.push((format!("{image}/manifests/{d}"), true));
            }
        }
        for (q, again) in found {
            if !out.contains(&q) {
                out.push(q.clone());
                if again {
                    todo.push(q);
                }
            }
        }
    }
    out
}

/// What a proxy's fetch of a manifest brings: its row, kept, or why not.
pub type Fetched = Result<pkgpod_engine::cache::CacheRow, Unfetched>;

/// Why a proxy's fetch of a manifest brought none (each failure logged
/// by then).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Unfetched {
    /// The upstream has no such manifest.
    Missing,
    /// The upstream could not be asked, or what it sent could not be
    /// used.
    Failed,
    /// What it sent could not be kept here: the server's failure.
    Here(pkgpod_proto::Failed),
}

/// A manifest's fetch, as the requests for it wait for it.
pub type Fetch =
    futures_util::future::Shared<futures_util::future::BoxFuture<'static, Option<Fetched>>>;

/// The fetch of `path` for proxy `repo` that runs now, or else `fetch`,
/// run as a task of its own: a request for a manifest while it is
/// fetched shares that fetch rather than ask again (each would hold a
/// thread and a connection while the registry is slow, and an answer
/// sent later could be kept first, then replaced by the earlier one).
pub(super) fn shared(
    app: &Arc<dyn Host>,
    repo: &str,
    path: &str,
    fetch: impl std::future::Future<Output = Fetched> + Send + 'static,
) -> Fetch {
    use futures_util::FutureExt;
    /// Forgotten when its task ends (what it brings is kept by then).
    struct Ends(Arc<dyn Host>, (String, String));
    impl Drop for Ends {
        fn drop(&mut self) {
            self.0
                .state()
                .fetching
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.1);
        }
    }
    let key = (repo.to_string(), path.to_string());
    let mut m = app
        .state()
        .fetching
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(f) = m.get(&key) {
        return f.clone();
    }
    let ends = Ends(app.clone(), key.clone());
    let task = tokio::spawn(async move {
        let _ends = ends;
        fetch.await
    });
    let f = task.map(Result::ok).boxed().shared();
    m.insert(key, f.clone());
    f
}

/// What a proxy says where its upstream could not be asked, whatever
/// failed: one text for every caller, which names no address (only
/// those who may write the proxy are shown where it fetches from, and
/// a group relays the answer of its proxy member). Why is logged
/// ([`Host::upstream_failed`]).
const UPSTREAM_FAILED: &str = "the proxy's upstream could not be asked";

/// What a proxy's answer says, as its group reads it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Said {
    /// Its own: what was asked, or why it is not answered (a request
    /// it refuses, the server's failure).
    Answer,
    /// That it has nothing there: its upstream has not (or is not asked
    /// for it), or a proxy answers no such request.
    Missing,
    /// That its upstream could not be asked (logged).
    Failed,
}

/// The server's own failure as a proxy's client is told it: 500, or 507
/// when a disk is full, in words that name nothing (the log has what).
fn here(f: pkgpod_proto::Failed) -> Response {
    oci_err(f.status(), "UNKNOWN", f.to_string())
}

/// A proxy's answer: manifests by tag (metadata) and by digest, and
/// blobs (files), each checked against its digest. What its upstream
/// has not is not here (404); where it could not be asked, the proxy's
/// own 502 ([`UPSTREAM_FAILED`]), unless a tag's manifest is kept; where
/// what it sent could not be kept, the server's failure (500 or 507).
/// With what the answer says, for a group.
pub(super) async fn proxy(
    app: &Arc<dyn Host>,
    r: &RepoInfo,
    image: &str,
    target: &Target,
    method: &Method,
    uri: http::Uri,
    headers: http::HeaderMap,
) -> (Said, Response) {
    use pkgpod_engine::cache::{CacheKind, CacheRow};
    let head = *method == Method::HEAD;
    // A reference that is neither a tag nor a digest is not sent on.
    if let Target::Manifest(re) = target
        && let Err(e) = check_ref(re)
    {
        return (Said::Answer, e);
    }
    let excluded = r
        .setting_list("exclude")
        .iter()
        .any(|p| match p.strip_suffix('*') {
            Some(pre) => image.starts_with(pre),
            None => image == p,
        });
    let unknown = |what: &str| {
        oci_err(
            StatusCode::NOT_FOUND,
            "MANIFEST_UNKNOWN",
            format!("{image}:{what} is not here"),
        )
    };
    if excluded {
        return (Said::Missing, unknown("excluded"));
    }
    let upstream = r.setting_str("upstream").to_string();
    if !app.state().upstream.names(&upstream, image) {
        app.upstream_failed(
            &r.name,
            Failure::Nowhere,
            &format!("{upstream:?} with {image:?} names no image of a registry"),
        );
        let e = oci_err(
            StatusCode::BAD_GATEWAY,
            "UNKNOWN",
            "the proxy's upstream is not a registry",
        );
        return (Said::Failed, e);
    }
    let up = (upstream, image.to_string());
    // A blocking client: made off the async threads, then kept by the
    // upstream (it goes with the registry's State).
    let (app2, name) = (app.clone(), r.name.clone());
    let reg = blocking(move || app2.state().upstream.ready(&name)).await;
    match reg {
        Some(Ok(())) => {}
        Some(Err(e)) => {
            // Its client could not be made.
            app.upstream_failed(&r.name, Failure::Here, &e);
            let e = oci_err(StatusCode::BAD_GATEWAY, "UNKNOWN", UPSTREAM_FAILED);
            return (Said::Failed, e);
        }
        None => return (Said::Answer, here(Default::default())),
    };
    let ttl = r
        .settings
        .get("metadata_minutes")
        .and_then(Value::as_i64)
        .unwrap_or(30)
        .max(0)
        * 60;
    let now = pkgpod_base::now();
    let (app2, repo2) = (app.clone(), r.name.clone());
    let cached = move |path: String| {
        let (app2, repo2) = (app2.clone(), repo2.clone());
        async move {
            blocking(move || app2.engine().cache_get(&repo2, &path).ok().flatten())
                .await
                .flatten()
        }
    };
    // Owning what they use: a tag's fetch may outlive the request.
    let named = image.to_string();
    let row =
        move |path: String, kind, sha: Digest, size: u64, ct: String, version: String| CacheRow {
            path,
            kind,
            sha256: Some(sha),
            size,
            content_type: ct,
            etag: String::new(),
            last_modified: String::new(),
            fetched: now,
            used: now,
            pinned: false,
            name: named.clone(),
            version,
        };
    // Not over a row kept after this request began: a tag's fetch may
    // land late (what a digest names is the same whoever keeps it).
    let put = {
        let (app, r) = (app.clone(), r.clone());
        move |rw: CacheRow| {
            let (app2, r2) = (app.clone(), r.clone());
            blocking(move || app2.keep(&r2, &rw, Some(now)))
        }
    };
    match target {
        Target::Manifest(re) => {
            let by_tag = !re.starts_with("sha256:");
            let path = format!("{image}/manifests/{re}");
            let have = cached(path.clone()).await;
            let fresh = have
                .as_ref()
                .is_some_and(|h| !by_tag || now - h.fetched < ttl);
            // While the upstream did not answer in time: what a tag
            // named is kept, without asking it.
            let quiet = have.is_some() && app.is_quiet(&r.name, &path);
            let got = if fresh || quiet {
                have.clone()
            } else {
                // Fetched and kept by a task of its own, which requests
                // for it meanwhile share: what a tag names, sent after the
                // wait below, is kept all the same.
                let (app2, r2, reg2, up2) = (app.clone(), r.clone(), app.clone(), up.clone());
                let (re2, path2, image2) = (re.clone(), path.clone(), image.to_string());
                let (row, put) = (row.clone(), put.clone());
                let fetch = async move {
                    let (re3, name3) = (re2.clone(), r2.name.clone());
                    // Given up while its path is still held for it (the
                    // client's timeout is an hour, for blobs).
                    let within = std::time::Duration::from_secs(app2.quiet_secs() as u64);
                    let asked = blocking(move || {
                        reg2.state()
                            .upstream
                            .manifest(&name3, &up2.0, &up2.1, &re3, within)
                    })
                    .await;
                    let (body, mt, digest) = match asked {
                        Some(Got::Found(m)) => m,
                        Some(Got::Missing) => {
                            // What the tag names now, kept as what it
                            // named is: nothing (served while the upstream
                            // is not there; docker asks such tags as it
                            // pulls, the referrers' `sha256-<hex>`).
                            if by_tag {
                                let _ = put(CacheRow {
                                    path: path2,
                                    kind: CacheKind::Miss,
                                    sha256: None,
                                    size: 0,
                                    content_type: String::new(),
                                    etag: String::new(),
                                    last_modified: String::new(),
                                    fetched: now,
                                    used: now,
                                    pinned: false,
                                    name: image2,
                                    version: re2,
                                })
                                .await;
                            }
                            return Err(Unfetched::Missing);
                        }
                        Some(Got::Failed(kind, why)) => {
                            app2.upstream_failed(&r2.name, kind, &format!("{path2}: {why}"));
                            return Err(Unfetched::Failed);
                        }
                        None => return Err(Unfetched::Here(Default::default())),
                    };
                    let store = r2.store();
                    let stored = blocking(move || store.put_bytes(&body)).await;
                    let (sha, size) = match stored {
                        Some(Ok(kept)) => kept,
                        Some(Err(e)) => {
                            let why = format!("{path2}: storing the manifest: {e}");
                            app2.upstream_failed(&r2.name, Failure::Here, &why);
                            return Err(Unfetched::Here(pkgpod_proto::Failed { full: e.full() }));
                        }
                        None => return Err(Unfetched::Here(Default::default())),
                    };
                    if format!("sha256:{}", sha.hex()) != digest {
                        app2.upstream_failed(
                            &r2.name,
                            Failure::Digest,
                            &format!("{path2}: the manifest it sent is not its digest {digest}"),
                        );
                        return Err(Unfetched::Failed);
                    }
                    let kind = if by_tag {
                        CacheKind::Meta
                    } else {
                        CacheKind::File
                    };
                    let tagged = row(path2, kind, sha, size, mt.clone(), re2.clone());
                    let _ = put(tagged.clone()).await;
                    if by_tag {
                        let _ = put(row(
                            format!("{image2}/manifests/{digest}"),
                            CacheKind::File,
                            sha,
                            size,
                            mt,
                            re2,
                        ))
                        .await;
                    }
                    shrink(&app2, &r2).await;
                    Ok(tagged)
                };
                let fetch = shared(app, &r.name, &path, fetch);
                let fetched = match &have {
                    // What a tag named is kept: not waited for long. The
                    // upstream answered if it said what it has.
                    Some(_) => {
                        let got = |got: &Option<Fetched>| {
                            matches!(
                                got,
                                Some(Ok(_) | Err(Unfetched::Missing | Unfetched::Here(_)))
                            )
                        };
                        app.waited(&r.name, &path, fetch, got).await.flatten()
                    }
                    None => fetch.await,
                };
                match fetched {
                    Some(Ok(tagged)) => Some(tagged),
                    // Not there: what it named before is not served.
                    Some(Err(Unfetched::Missing)) => None,
                    // The upstream not there, not in time, or what it
                    // sent not kept: as it was (that it named nothing
                    // too).
                    _ if have.is_some() => have.clone(),
                    Some(Err(Unfetched::Failed)) => {
                        let e = oci_err(StatusCode::BAD_GATEWAY, "UNKNOWN", UPSTREAM_FAILED);
                        return (Said::Failed, e);
                    }
                    Some(Err(Unfetched::Here(f))) => return (Said::Answer, here(f)),
                    None => return (Said::Answer, here(Default::default())),
                }
            };
            // Not there, or kept as not there.
            let Some((got, sha)) = got.and_then(|g| g.sha256.map(|sha| (g, sha))) else {
                return (Said::Missing, unknown(re));
            };
            // As a hosted repository's: its ETag the digest, a 304 to
            // an If-None-Match that names it (once the tag is settled
            // above, so a client asking again sees it move).
            let file = r.store().path(&sha);
            let read = async move { tokio::fs::read(file).await.ok() };
            let m = (&sha, got.size, got.content_type.as_str());
            // Kept, but gone from the store: not another's to answer.
            let Some(resp) = manifest_reply(&headers, head, !by_tag, m, read).await else {
                return (Said::Answer, unknown(re));
            };
            // A client that has it already (a 304) did not pull it.
            if by_tag && !head && resp.status() == StatusCode::OK {
                app.downloaded(resp.status(), &r.name, image, re);
            }
            used(app, r, &path);
            used(app, r, &format!("{image}/manifests/sha256:{}", sha.hex()));
            (Said::Answer, resp)
        }
        Target::Blob(d) => {
            let Ok(want) = parse_digest(d) else {
                let e = oci_err(StatusCode::BAD_REQUEST, "DIGEST_INVALID", "not a digest");
                return (Said::Answer, e);
            };
            let path = format!("{image}/blobs/{d}");
            if cached(path.clone()).await.is_none() {
                let (reg2, up2, d2, store) = (app.clone(), up.clone(), d.clone(), r.store());
                let name2 = r.name.clone();
                // What the upstream gave, kept; or the store's failure
                // (writing what it sent, or keeping it).
                let stored = blocking(move || -> pkgpod_base::Result<Got<(Digest, u64)>> {
                    let mut inc = store.incoming()?;
                    let path = inc.path().to_path_buf();
                    let asked = reg2
                        .state()
                        .upstream
                        .blob(&name2, &up2.0, &up2.1, &d2, &mut inc);
                    match asked.map_err(|e| pkgpod_base::Error::io(&path, e))? {
                        Got::Found(_) => {}
                        Got::Missing => return Ok(Got::Missing),
                        Got::Failed(kind, why) => return Ok(Got::Failed(kind, why)),
                    }
                    match store.commit(inc, Some(&want)) {
                        Ok(kept) => Ok(Got::Found(kept)),
                        Err(pkgpod_base::Error::Invalid(e)) => Ok(Got::Failed(Failure::Digest, e)),
                        Err(e) => Err(e),
                    }
                })
                .await;
                match stored {
                    Some(Ok(Got::Found((sha, size)))) => {
                        let _ = put(row(
                            path.clone(),
                            CacheKind::File,
                            sha,
                            size,
                            "application/octet-stream".into(),
                            String::new(),
                        ))
                        .await;
                        shrink(app, r).await;
                    }
                    Some(Ok(Got::Missing)) => {
                        let e = oci_err(
                            StatusCode::NOT_FOUND,
                            "BLOB_UNKNOWN",
                            format!("{image}@{d} is not here"),
                        );
                        return (Said::Missing, e);
                    }
                    Some(Ok(Got::Failed(kind, e))) => {
                        app.upstream_failed(&r.name, kind, &format!("{path}: {e}"));
                        let e = oci_err(StatusCode::BAD_GATEWAY, "BLOB_UNKNOWN", UPSTREAM_FAILED);
                        return (Said::Failed, e);
                    }
                    Some(Err(e)) => {
                        let why = format!("{path}: storing the blob: {e}");
                        app.upstream_failed(&r.name, Failure::Here, &why);
                        return (Said::Answer, here(pkgpod_proto::Failed { full: e.full() }));
                    }
                    None => return (Said::Answer, here(Default::default())),
                }
            }
            let mut again = Request::new(body::empty());
            *again.method_mut() = method.clone();
            *again.uri_mut() = uri;
            *again.headers_mut() = headers;
            used(app, r, &path);
            let resp = app.serve_blob(r.store().path(&want), want, again).await;
            (Said::Answer, blob_reply(resp, &want))
        }
        // Its group asks the others.
        _ => {
            let e = oci_err(
                StatusCode::NOT_FOUND,
                "UNSUPPORTED",
                "a proxy answers manifests and blobs",
            );
            (Said::Missing, e)
        }
    }
}
