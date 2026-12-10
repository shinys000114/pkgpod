// SPDX-License-Identifier: AGPL-3.0-only

//! A proxy's registry: manifests and blobs fetched from its upstream
//! through the server's fetch coordinator, and kept.

use super::*;

/// The refusal of blob `sha` of proxy `r`, a file of version `item`
/// (an image's tag, the image in its format's key), if it is not served
/// ([`Host::withheld`]).
async fn withheld(
    app: &Arc<dyn Host>,
    r: &RepoInfo,
    sha: Option<Digest>,
    item: Option<(String, String)>,
) -> Option<Response> {
    if sha.is_none() && item.is_none() {
        return None;
    }
    let (app, r) = (app.clone(), r.clone());
    blocking(move || {
        let item = item.as_ref().map(|(n, v)| (n.as_str(), v.as_str()));
        app.withheld(&r, sha.as_ref(), item)
    })
    .await
    .flatten()
}

/// The refusal of manifest `d` of `image` (`named` in its format's key)
/// in proxy `r`, asked for by its digest, where a tag of the image that
/// is quarantined names it in the cache, or names an index kept there
/// that lists it (a platform's manifest; [`lists`]) ([`Host::withheld`]
/// of that tag).
async fn quarantined_digest(
    app: &Arc<dyn Host>,
    r: &RepoInfo,
    image: &str,
    named: &str,
    d: Digest,
) -> Option<Response> {
    let (app, r) = (app.clone(), r.clone());
    let (image, named) = (image.to_string(), named.to_string());
    blocking(move || {
        let states = app.engine().state_rows(r.id).ok()?;
        states
            .iter()
            .filter(|s| s.name == named && s.state == pkgpod_engine::State::Quarantined)
            .find_map(|s| {
                let at = format!("{image}/manifests/{}", s.version);
                let row = app.engine().cache_row(r.id, &at).ok()??;
                let top = row.sha256?;
                if top != d && !lists(&r, top, &d) {
                    return None;
                }
                app.withheld(&r, None, Some((&named, &s.version)))
            })
    })
    .await
    .flatten()
}

/// Whether the index of digest `top` in proxy `r`'s store lists
/// manifest `d`, itself or through an index it lists that is kept too.
/// Only indexes are read (a manifest's entry in one says whether it is
/// one), a few at most.
fn lists(r: &RepoInfo, top: Digest, d: &Digest) -> bool {
    let (mut todo, mut read) = (vec![top], HashSet::new());
    while let Some(m) = todo.pop() {
        if !read.insert(m) || read.len() > 16 {
            continue;
        }
        let Ok(body) = std::fs::read(r.store().path(&m)) else {
            continue;
        };
        let v: Value = serde_json::from_slice(&body).unwrap_or_default();
        for e in v["manifests"].as_array().into_iter().flatten() {
            let Some(c) = e["digest"].as_str().and_then(|x| parse_digest(x).ok()) else {
                continue;
            };
            if c == *d {
                return true;
            }
            if matches!(
                e["mediaType"].as_str(),
                Some(crate::OCI_INDEX | crate::DOCKER_LIST)
            ) {
                todo.push(c);
            }
        }
    }
    false
}

pub(super) fn used(app: &Arc<dyn Host>, r: &RepoInfo, path: &str) {
    let (app2, name, path) = (app.clone(), r.name.clone(), path.to_string());
    tokio::spawn(async move {
        let _ = blocking(move || app2.engine().cache_used(&name, &path)).await;
    });
}

/// What a pin (or an unpin) of `paths` in proxy `r`'s cache reaches
/// there: each path, and what a manifest kept at one names that is
/// kept apart: a manifest asked for by a tag, itself by its digest; an
/// index, its platform manifests; a manifest, its config and layers
/// (these are shared, so they carry no tag of their own). Each once.
/// The server's cache API asks it of every OCI proxy's pin; it blocks,
/// reading the manifests kept.
pub fn pin_closure(engine: &pkgpod_engine::Engine, r: &RepoInfo, paths: &[String]) -> Vec<String> {
    reach(paths, |p| {
        let sha = engine.cache_row(r.id, p).ok()??.sha256?;
        let body = std::fs::read(r.store().path(&sha)).ok()?;
        Some((sha, body))
    })
}

/// What `paths` reach ([`pin_closure`]), as `kept` reads the manifest
/// kept at a path: its digest and its bytes.
fn reach(paths: &[String], kept: impl Fn(&str) -> Option<(Digest, Vec<u8>)>) -> Vec<String> {
    let (mut out, mut seen) = (Vec::new(), HashSet::new());
    for p in paths {
        if seen.insert(p.clone()) {
            out.push(p.clone());
        }
    }
    let mut todo = out.clone();
    while let Some(p) = todo.pop() {
        // A manifest's path, read from the right as a request's is: an
        // image's name may have a `manifests` component.
        let segs: Vec<String> = p.split('/').map(String::from).collect();
        let Some((image, Target::Manifest(_))) = parse_target(&segs) else {
            continue;
        };
        let image = image.join("/");
        let Some((sha, body)) = kept(&p) else {
            continue;
        };
        let mut found = vec![(format!("{image}/manifests/sha256:{}", sha.hex()), false)];
        let v = serde_json::from_slice::<Value>(&body).unwrap_or_default();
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
            if seen.insert(q.clone()) {
                out.push(q.clone());
                if again {
                    todo.push(q);
                }
            }
        }
    }
    out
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

/// Blob `d` of proxy `r` (at `path`) as it arrives from the proxy's
/// upstream (`f`), kept as it is sent, as request headers `h` ask for
/// it: whole, or the one range they name once its bytes are in; its
/// length, if the upstream said it, its ETag as the blob kept is served
/// with (a client that has it asks again with it), and its bytes (a
/// HEAD's none). Each chunk is sent once the next is in, and the last
/// once the blob is all there and of its digest, as it is stored (a
/// slow disk or commit does not leave the client waiting for it). A
/// fetch that fails, or a blob not of its digest, ends the body before
/// its end, and any end before it is logged ([`fetch::Watched`],
/// [`Host::answer_cut`]).
fn streamed(
    app: &Arc<dyn Host>,
    r: &RepoInfo,
    path: &str,
    f: fetch::Follower,
    d: &Digest,
    head: bool,
    h: &http::HeaderMap,
) -> Response {
    let etag = format!("\"{}\"", d.hex());
    // A client that has it, by its ETag (its digest, which names these
    // bytes alone), is told so while it is still fetched, as it is once
    // kept.
    if inm_names(h, &etag) {
        let mut resp = reply(StatusCode::NOT_MODIFIED);
        set(&mut resp, "ETag", &etag);
        return blob_reply(resp, d);
    }
    let range = f.len.and_then(|n| one_range(h, n).map(|r| (r, n)));
    let st = match range {
        Some(_) => StatusCode::PARTIAL_CONTENT,
        None => StatusCode::OK,
    };
    let mut resp = reply(st);
    set(&mut resp, "ETag", &etag);
    set(&mut resp, "Accept-Ranges", "bytes");
    let up = r
        .settings
        .get("upstream")
        .and_then(Value::as_str)
        .unwrap_or("");
    let (body, len, what) = match range {
        Some(((start, end), n)) => {
            set(
                &mut resp,
                "Content-Range",
                &format!("bytes {start}-{end}/{n}"),
            );
            let len = end - start + 1;
            set(&mut resp, "Content-Length", &len.to_string());
            let what = format!("GET {path} (bytes {start}-{end}) from {up}");
            ((!head).then(|| f.range(start, Some(end))), Some(len), what)
        }
        None => {
            if let Some(n) = f.len {
                set(&mut resp, "Content-Length", &n.to_string());
            }
            let len = f.len;
            (
                (!head).then(|| f.body()),
                len,
                format!("GET {path} from {up}"),
            )
        }
    };
    if let Some(b) = body {
        let (app, repo) = (app.clone(), r.name.clone());
        let tell = move |line: &str, left: bool| app.answer_cut(&repo, line, left);
        *resp.body_mut() = body::from_stream(fetch::Watched::new(b, what, len, tell));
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
    // Its `include` and `exclude`, of the image's name in its format's
    // key, as a group reads them.
    let format = app.engine().format(&r.format).ok().cloned();
    let key = |n: &str| format.as_ref().and_then(|f| f.name_key(n));
    let named = key(image).unwrap_or_else(|| image.to_string());
    let excluded = !pkgpod_proto::group::Names::of(r, &key).asks(&named);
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
    // An image a hosted registry here publishes: not fetched.
    let (app2, r2, named2) = (app.clone(), r.clone(), named.clone());
    if blocking(move || app2.published_here(&r2, &named2)).await == Some(true) {
        let mut no = unknown("published here");
        if let Ok(v) = http::HeaderValue::from_str("published here") {
            no.headers_mut().insert("x-pkgpod-why", v);
        }
        return (Said::Missing, no);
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
    // Redacted (a blob, a manifest by its digest), or a tag quarantined
    // (of the image's name in its format's key): refused, the upstream
    // not asked.
    let asked = match target {
        Target::Manifest(re) if re.starts_with("sha256:") => (parse_digest(re).ok(), None),
        Target::Manifest(re) => (None, Some((named.clone(), re.clone()))),
        _ => (blob, None),
    };
    if let Some(no) = withheld(app, r, asked.0, asked.1).await {
        return (Said::Answer, no);
    }
    // A manifest asked for by its digest that a quarantined tag names
    // in the cache: refused as the tag is.
    if let Target::Manifest(re) = target
        && let Ok(d) = parse_digest(re)
        && let Some(no) = quarantined_digest(app, r, image, &named, d).await
    {
        return (Said::Answer, no);
    }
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
            // The manifest a tag names, redacted.
            if by_tag && let Some(no) = withheld(app, r, Some(sha), None).await {
                return (Said::Answer, no);
            }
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
                fetch::Answer::Stream(f) => {
                    let resp = streamed(app, r, &path, f, &digest, head, &headers);
                    (Said::Answer, resp)
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A digest of `c` repeated.
    fn d(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    /// A manifest of config `cfg` and `layers`.
    fn manifest(cfg: &str, layers: &[&str]) -> Vec<u8> {
        let layers: Vec<Value> = layers.iter().map(|l| json!({"digest": l})).collect();
        let m = json!({"schemaVersion": 2, "config": {"digest": cfg}, "layers": layers});
        m.to_string().into_bytes()
    }

    /// An index of `children`.
    fn index(children: &[&str]) -> Vec<u8> {
        let kids: Vec<Value> = children.iter().map(|c| json!({"digest": c})).collect();
        json!({"schemaVersion": 2, "manifests": kids})
            .to_string()
            .into_bytes()
    }

    /// What `paths` reach where `kept` holds manifests (at a path, its
    /// digest and bytes); a path it is asked for that is not a
    /// manifest's fails the test.
    fn reached(kept: &[(String, String, Vec<u8>)], paths: &[&str]) -> Vec<String> {
        let paths: Vec<String> = paths.iter().map(|p| p.to_string()).collect();
        reach(&paths, |p| {
            assert!(p.contains("/manifests/"), "{p} is read as a manifest");
            let (_, sha, body) = kept.iter().find(|(at, ..)| at == p)?;
            Some((parse_digest(sha).unwrap(), body.clone()))
        })
    }

    /// A tag reaches its manifest by its digest, and the manifest's
    /// config and layers; its manifest by digest reaches the same.
    #[test]
    fn pin_a_tag_reaches_its_manifest_by_digest_config_and_layers() {
        let m = manifest(&d('c'), &[&d('1'), &d('2')]);
        let by_digest = format!("team/app/manifests/{}", d('a'));
        let kept = [
            ("team/app/manifests/1.0.0".into(), d('a'), m.clone()),
            (by_digest.clone(), d('a'), m),
        ];
        let all = vec![
            "team/app/manifests/1.0.0".to_string(),
            by_digest.clone(),
            format!("team/app/blobs/{}", d('c')),
            format!("team/app/blobs/{}", d('1')),
            format!("team/app/blobs/{}", d('2')),
        ];
        assert_eq!(reached(&kept, &["team/app/manifests/1.0.0"]), all);
        assert_eq!(reached(&kept, &[&by_digest]), all[1..].to_vec());
    }

    /// An index reaches its platform manifests and what each names;
    /// one not kept, itself alone. What two name is there once.
    #[test]
    fn pin_an_index_reaches_its_platform_manifests_and_theirs() {
        let amd = format!("app/manifests/{}", d('b'));
        let arm = format!("app/manifests/{}", d('e'));
        let kept = [
            (
                "app/manifests/multi".into(),
                d('f'),
                index(&[&d('b'), &d('d'), &d('e')]),
            ),
            (amd.clone(), d('b'), manifest(&d('c'), &[&d('1')])),
            (arm.clone(), d('e'), manifest(&d('c'), &[&d('2')])),
        ];
        assert_eq!(
            reached(&kept, &["app/manifests/multi"]),
            vec![
                "app/manifests/multi".to_string(),
                format!("app/manifests/{}", d('f')),
                amd,
                format!("app/manifests/{}", d('d')),
                arm,
                format!("app/blobs/{}", d('c')),
                format!("app/blobs/{}", d('2')),
                format!("app/blobs/{}", d('1')),
            ]
        );
    }

    /// An image's name split from the right, as a request's is: one
    /// with a `manifests` component reaches its own blobs, and its blob
    /// is read as no manifest.
    #[test]
    fn pin_an_image_name_with_a_manifests_component() {
        let tag = "a/manifests/b/manifests/1";
        let kept = [(tag.into(), d('a'), manifest(&d('c'), &[&d('1')]))];
        assert_eq!(
            reached(&kept, &[tag]),
            vec![
                tag.to_string(),
                format!("a/manifests/b/manifests/{}", d('a')),
                format!("a/manifests/b/blobs/{}", d('c')),
                format!("a/manifests/b/blobs/{}", d('1')),
            ]
        );
        let blob = format!("a/manifests/b/blobs/{}", d('c'));
        assert_eq!(reached(&kept, &[&blob]), vec![blob.clone()]);
    }

    /// A blob, a tag not kept and what is not a registry path reach
    /// themselves alone, each once; a manifest that is not JSON, its
    /// digest.
    #[test]
    fn pin_what_names_nothing_reaches_itself_alone() {
        let kept = [("app/manifests/odd".into(), d('a'), b"not json".to_vec())];
        let blob = format!("app/blobs/{}", d('c'));
        let asked = [blob.as_str(), "app/manifests/gone", "readme", blob.as_str()];
        assert_eq!(
            reached(&kept, &asked),
            vec![blob.clone(), "app/manifests/gone".into(), "readme".into()]
        );
        assert_eq!(
            reached(&kept, &["app/manifests/odd"]),
            vec![
                "app/manifests/odd".to_string(),
                format!("app/manifests/{}", d('a'))
            ]
        );
    }
}
