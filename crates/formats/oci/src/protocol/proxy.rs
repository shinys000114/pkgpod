// SPDX-License-Identifier: AGPL-3.0-only

//! A proxy's registry: manifests and blobs fetched from its upstream
//! through the server's fetch coordinator, and kept.

use super::*;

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

/// What a fetch waited for through [`Host::waited`] brings: its row,
/// kept, or why not. (The registry's proxies fetch through
/// [`Host::lookup`]; the server's port still takes it.)
pub type Fetched = Result<pkgpod_engine::cache::CacheRow, Unfetched>;

/// Why a fetch brought no row.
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

/// A fetch, as [`Host::waited`] waits for it.
pub type Fetch =
    futures_util::future::Shared<futures_util::future::BoxFuture<'static, Option<Fetched>>>;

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

/// How long a request for a tag kept as not there waits for the
/// upstream, as the coordinator waits before it answers what is kept:
/// then the tag is still not there, and the fetch goes on.
const MISS_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The server's own failure as a proxy's client is told it: 500, or 507
/// when a disk is full, in words that name nothing (the log has what).
fn here(f: pkgpod_proto::Failed) -> Response {
    oci_err(f.status(), "UNKNOWN", f.to_string())
}

/// A manifest (by digest: a file, as it arrives) read whole, at most
/// `max` bytes: what came, checked, or why not.
async fn gather(f: fetch::Follower, max: usize) -> Result<Vec<u8>, String> {
    let mut body = f.body();
    let mut out = Vec::new();
    while let Some(c) = body.next().await {
        let c = c.map_err(|e| e.to_string())?;
        if out.len() + c.len() > max {
            return Err(format!("larger than {max} bytes"));
        }
        out.extend_from_slice(&c);
    }
    Ok(out)
}

/// The one range of a blob of `len` bytes that request headers `h` ask
/// for (`bytes=a-b`, `bytes=a-`, `bytes=-n`), inclusive; none where they
/// ask for none, for several, for one past its end, or with If-Range
/// (the whole blob is answered then).
fn one_range(h: &http::HeaderMap, len: u64) -> Option<(u64, u64)> {
    if len == 0 || h.contains_key(header::IF_RANGE) {
        return None;
    }
    let v = h.get(header::RANGE)?.to_str().ok()?.trim();
    let v = v.strip_prefix("bytes=")?;
    if v.contains(',') {
        return None;
    }
    let (a, b) = v.split_once('-')?;
    let (a, b) = (a.trim(), b.trim());
    let (start, end) = if a.is_empty() {
        let n: u64 = b.parse().ok()?;
        if n == 0 {
            return None;
        }
        (len.saturating_sub(n), len - 1)
    } else {
        let start: u64 = a.parse().ok()?;
        let end = match b {
            "" => len - 1,
            _ => b.parse::<u64>().ok()?.min(len - 1),
        };
        (start, end)
    };
    (start <= end).then_some((start, end))
}

/// Blob `d` as it arrives from the proxy's upstream (`f`), kept as it
/// is sent, as request headers `h` ask for it: whole, or the one range
/// they name once its bytes are in; its length, if the upstream said
/// it, its ETag as the blob kept is served with (a client that has it
/// asks again with it), and its bytes (a HEAD's none). A fetch that
/// fails ends the body before its end.
fn streamed(f: fetch::Follower, d: &Digest, head: bool, h: &http::HeaderMap) -> Response {
    let range = f.len.and_then(|n| one_range(h, n).map(|r| (r, n)));
    let st = match range {
        Some(_) => StatusCode::PARTIAL_CONTENT,
        None => StatusCode::OK,
    };
    let mut resp = reply(st);
    set(&mut resp, "ETag", &format!("\"{}\"", d.hex()));
    set(&mut resp, "Accept-Ranges", "bytes");
    let body = match range {
        Some(((start, end), n)) => {
            set(
                &mut resp,
                "Content-Range",
                &format!("bytes {start}-{end}/{n}"),
            );
            set(&mut resp, "Content-Length", &(end - start + 1).to_string());
            (!head).then(|| f.range(start, Some(end)))
        }
        None => {
            if let Some(n) = f.len {
                set(&mut resp, "Content-Length", &n.to_string());
            }
            (!head).then(|| f.body())
        }
    };
    if let Some(b) = body {
        *resp.body_mut() = body::from_stream(b);
    }
    blob_reply(resp, d)
}

/// A proxy's answer: manifests by tag (metadata) and by digest, and
/// blobs (files), each checked against its digest, fetched through the
/// server's coordinator ([`Host::lookup`]): one fetch of each at a
/// time, which requests follow and which goes on when they leave; a
/// blob is streamed to its requests as it arrives, and a HEAD of one
/// not kept asks the upstream only for its HEAD. A blob or a manifest
/// by digest comes from the proxy's fallbacks where its upstream fails
/// (a tag's manifest from its upstream alone). What its upstream has
/// not is not here (404); where it could not be asked, the proxy's own
/// 502 ([`UPSTREAM_FAILED`]), unless a tag's manifest is kept; where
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
    use pkgpod_engine::cache::CacheKind;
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
    let (path, by_tag, blob) = match target {
        Target::Manifest(re) => (
            format!("{image}/manifests/{re}"),
            !re.starts_with("sha256:"),
            None,
        ),
        Target::Blob(d) => {
            let Ok(digest) = parse_digest(d) else {
                let e = oci_err(StatusCode::BAD_REQUEST, "DIGEST_INVALID", "not a digest");
                return (Said::Answer, e);
            };
            (format!("{image}/blobs/{d}"), false, Some(digest))
        }
        // Its group asks the others.
        _ => {
            let e = oci_err(
                StatusCode::NOT_FOUND,
                "UNSUPPORTED",
                "a proxy answers manifests and blobs",
            );
            return (Said::Missing, e);
        }
    };
    // Where its upstream could not be asked: logged (`why` names the
    // path), and its 502 (a blob's code says so).
    let code = match target {
        Target::Blob(_) => "BLOB_UNKNOWN",
        _ => "UNKNOWN",
    };
    let failed = |kind: Failure, why: &str| {
        app.upstream_failed(&r.name, kind, why);
        let e = oci_err(StatusCode::BAD_GATEWAY, code, UPSTREAM_FAILED);
        (Said::Failed, e)
    };
    // Its upstream as it is now, and what it keeps of it.
    let (app2, id, path2) = (app.clone(), r.id, path.clone());
    let now = blocking(move || -> Result<_, fetch::Fault> {
        let (generation, up, fallbacks) = app2.upstream(id)?;
        let have = app2.cached(id, &path2).map_err(fetch::Fault::Here)?;
        Ok((generation, up, fallbacks, have))
    })
    .await;
    let (generation, up, fallbacks, have) = match now {
        Some(Ok(x)) => x,
        Some(Err(fetch::Fault::Upstream(kind, why))) => {
            return failed(kind, &format!("{path}: {why}"));
        }
        Some(Err(fetch::Fault::Here(f))) => return (Said::Answer, here(f)),
        None => return (Said::Answer, here(Default::default())),
    };
    let ttl = r
        .settings
        .get("metadata_minutes")
        .and_then(Value::as_i64)
        .unwrap_or(30)
        .max(0)
        * 60;
    let key = match (target, head) {
        (Target::Blob(_), true) => fetch::Key::head(id, generation, &path),
        _ => fetch::Key::get(id, generation, &path),
    };
    let mut want = fetch::Want::new(key, CacheKind::File, fetch::From::Via(up), MAX_BLOB);
    want.ttl = ttl;
    want.have = have.clone();
    want.name = image.to_string();
    match (target, blob) {
        (Target::Manifest(re), _) => {
            want.limit = crate::MAX_MANIFEST as u64;
            want.version = re.clone();
            if by_tag {
                // What a tag names, and its manifest by its digest, are
                // kept in one commit.
                want.kind = CacheKind::Meta;
                want.also = vec![fetch::Derived {
                    prefix: format!("{image}/manifests/"),
                    kind: CacheKind::File,
                }];
            } else {
                want.expect = Some(Expect::Sha256(re.clone()));
                want.fallbacks = fallbacks;
            }
            // That a tag is not there is kept: so it is while the
            // upstream does not answer, or cannot be asked (docker asks
            // such tags as it pulls, the referrers' `sha256-<hex>`).
            let kept_missing = by_tag && have.as_ref().is_some_and(|h| h.kind == CacheKind::Miss);
            let asked = app.lookup(want);
            let answer = match kept_missing {
                true => match tokio::time::timeout(MISS_WAIT, asked).await {
                    Ok(a) => a,
                    Err(_) => return (Said::Missing, unknown(re)),
                },
                false => asked.await,
            };
            let (sha, size, mt, body) = match answer {
                fetch::Answer::Fresh(row) | fetch::Answer::Stale(row) => match row.sha256 {
                    Some(sha) => (sha, row.size, row.content_type, None),
                    None => return (Said::Missing, unknown(re)),
                },
                // By digest, as it arrives: whole, checked.
                fetch::Answer::Stream(f) => {
                    let mt = f.content_type.clone();
                    let Ok(sha) = parse_digest(re) else {
                        return (Said::Missing, unknown(re));
                    };
                    match gather(f, crate::MAX_MANIFEST).await {
                        Ok(b) => (sha, b.len() as u64, mt, Some(b)),
                        Err(e) => return failed(Failure::Unanswered, &format!("{path}: {e}")),
                    }
                }
                fetch::Answer::Missing => return (Said::Missing, unknown(re)),
                fetch::Answer::Failed(fetch::Fault::Upstream(kind, why)) => {
                    if kept_missing {
                        app.upstream_failed(&r.name, kind, &why);
                        return (Said::Missing, unknown(re));
                    }
                    return failed(kind, &why);
                }
                fetch::Answer::Failed(fetch::Fault::Here(f)) => return (Said::Answer, here(f)),
                fetch::Answer::Moved(to) => {
                    return failed(Failure::Unusable, &format!("{path}: moved to {to}"));
                }
            };
            // As a hosted repository's: its ETag the digest, a 304 to
            // an If-None-Match that names it (once the tag is settled
            // above, so a client asking again sees it move).
            let file = r.store().path(&sha);
            let read = async move {
                match body {
                    Some(b) => Some(b),
                    None => tokio::fs::read(file).await.ok(),
                }
            };
            let m = (&sha, size, mt.as_str());
            // Kept, but gone from the store: not another's to answer.
            let Some(resp) = manifest_reply(&headers, head, !by_tag, m, read).await else {
                return (Said::Answer, unknown(re));
            };
            // A client that has it already (a 304) did not pull it.
            if by_tag && !head && resp.status() == StatusCode::OK {
                app.downloaded(resp.status(), r, image, re);
            }
            used(app, r, &path);
            used(app, r, &format!("{image}/manifests/sha256:{}", sha.hex()));
            (Said::Answer, resp)
        }
        (Target::Blob(d), Some(digest)) => {
            want.expect = Some(Expect::Sha256(d.clone()));
            want.fallbacks = fallbacks;
            match app.lookup(want).await {
                fetch::Answer::Fresh(_) | fetch::Answer::Stale(_) => {
                    let mut again = Request::new(body::empty());
                    *again.method_mut() = method.clone();
                    *again.uri_mut() = uri;
                    *again.headers_mut() = headers;
                    used(app, r, &path);
                    let resp = app.serve_blob(r.store().path(&digest), digest, again).await;
                    (Said::Answer, blob_reply(resp, &digest))
                }
                fetch::Answer::Stream(f) => (Said::Answer, streamed(f, &digest, head, &headers)),
                fetch::Answer::Missing => {
                    let e = oci_err(
                        StatusCode::NOT_FOUND,
                        "BLOB_UNKNOWN",
                        format!("{image}@{d} is not here"),
                    );
                    (Said::Missing, e)
                }
                fetch::Answer::Failed(fetch::Fault::Upstream(kind, why)) => failed(kind, &why),
                fetch::Answer::Failed(fetch::Fault::Here(f)) => (Said::Answer, here(f)),
                fetch::Answer::Moved(to) => {
                    failed(Failure::Unusable, &format!("{path}: moved to {to}"))
                }
            }
        }
        _ => unreachable!("only a manifest or a blob comes here"),
    }
}
