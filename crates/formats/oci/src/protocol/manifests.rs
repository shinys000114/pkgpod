// SPDX-License-Identifier: AGPL-3.0-only

//! Manifests of a hosted repository: read, pushed, deleted.

use super::*;

/// The manifest `re` (a tag or a digest) names in the current version:
/// (digest, size, media type).
pub(super) fn find_manifest(
    app: &dyn Host,
    r: &RepoInfo,
    image: &str,
    re: &str,
) -> Option<(Digest, u64, String)> {
    let v = app.engine().current(r).ok()??;
    let objs = app.engine().objects();
    let path = if re.starts_with("sha256:") {
        manifest_path(image, &parse_digest(re).ok()?)
    } else {
        match objs.resolve(&v.root, &tag_path(image, re)).ok()?? {
            Entry::Ref { target } => target,
            _ => return None,
        }
    };
    match objs.resolve(&v.root, &path).ok()?? {
        Entry::Blob { sha256, size, meta } => {
            Some((sha256, size, Parsed::from_meta(&meta).media_type))
        }
        _ => None,
    }
}

/// A manifest reference: a sha256 digest or a tag.
pub(super) fn check_ref(re: &str) -> Result<(), Response> {
    if re.starts_with("sha256:") {
        parse_digest(re)
            .map(|_| ())
            .map_err(|e| oci_err(StatusCode::BAD_REQUEST, "DIGEST_INVALID", e.to_string()))
    } else {
        crate::check_tag(re)
            .map_err(|e| oci_err(StatusCode::BAD_REQUEST, "TAG_INVALID", e.to_string()))
    }
}

/// Manifest `d`, `size` bytes of media type `mt`, as the answer to a
/// request with headers `h` (a HEAD if `head`) that named it by its
/// digest (`by_digest`) or by a tag, of a hosted repository or a proxy
/// alike: its type, length, digest, ETag (the digest) and lifetime
/// ([`lifetime`]), and the bytes `read` gives, which a HEAD (the GET's
/// headers) does not ask for. An If-None-Match that names the ETag is
/// answered 304 with the ETag, the lifetime and the digest, and no body
/// nor a body's headers. None if `read` found no bytes.
pub(super) async fn manifest_reply(
    h: &http::HeaderMap,
    head: bool,
    by_digest: bool,
    (d, size, mt): (&Digest, u64, &str),
    read: impl std::future::Future<Output = Option<Vec<u8>>>,
) -> Option<Response> {
    let digest = format!("sha256:{}", d.hex());
    let etag = format!("\"{digest}\"");
    let mut resp = if inm_names(h, &etag) {
        reply(StatusCode::NOT_MODIFIED)
    } else {
        let body = if head {
            body::empty()
        } else {
            body::full(read.await?)
        };
        let mut resp = reply(StatusCode::OK);
        *resp.body_mut() = body;
        set(&mut resp, "Content-Type", mt);
        set(&mut resp, "Content-Length", &size.to_string());
        resp
    };
    set(&mut resp, "Docker-Content-Digest", &digest);
    set(&mut resp, "ETag", &etag);
    set(&mut resp, "Cache-Control", lifetime(by_digest));
    Some(resp)
}

pub(super) async fn get_manifest(
    cx: &Ctx,
    re: &str,
    head: bool,
    headers: &http::HeaderMap,
) -> Response {
    if let Err(r) = check_ref(re) {
        return r;
    }
    let (app, r, image, re2) = (
        cx.app.clone(),
        cx.r.clone(),
        cx.image.clone(),
        re.to_string(),
    );
    // One a held change that ended unreleased brought alone is not
    // here, to anyone, until it is pushed again ([`rejected`]).
    let mut found = blocking(move || {
        find_manifest(&*app, &r, &image, &re2).filter(|(d, ..)| !rejected(&*app, &r, d))
    })
    .await;
    // Of an upload held for review, by its digest: not pulled until it
    // is released (403, and the held change's id). A push again while
    // it is held ends well, as the first did: who may write is answered
    // as if it were not held, the manifest as it was pushed (helm reads
    // back by its digest what it pushed by its digest, to tag it), and
    // a HEAD is told it is not here (docker asks whether each manifest
    // is there before it sends it, on a public repository with no
    // credentials, and takes a 403 there as a failed push).
    if let Some(Ok(d)) = re.starts_with("sha256:").then(|| parse_digest(re)) {
        let (app, r, image) = (cx.app.clone(), cx.r.clone(), cx.image.clone());
        let held = blocking(move || held_for(&*app, &r, &image, &d)).await;
        let held = match held {
            Some(Ok(held)) => held,
            Some(Err(no)) => return no,
            None => return oci_err(StatusCode::INTERNAL_SERVER_ERROR, "UNKNOWN", "failed"),
        };
        if let Some((id, put)) = held {
            let vis = visibility(&*cx.app, &cx.r);
            if role_of(&cx.caller, &cx.r.name, vis).await < Some(Role::Write) {
                return match head {
                    true => oci_err(
                        StatusCode::NOT_FOUND,
                        "MANIFEST_UNKNOWN",
                        format!("{}@{re} is not here", cx.name),
                    ),
                    false => oci_err(
                        StatusCode::FORBIDDEN,
                        "DENIED",
                        format!("{}@{re} is held for review; id {id}", cx.name),
                    ),
                };
            }
            if let (Some(None), Entry::Blob { sha256, size, meta }) = (&found, put) {
                found = Some(Some((sha256, size, Parsed::from_meta(&meta).media_type)));
            }
        }
    }
    let Some(Some((d, size, mt))) = found else {
        return oci_err(
            StatusCode::NOT_FOUND,
            "MANIFEST_UNKNOWN",
            format!("{}:{re} is not here", cx.name),
        );
    };
    // Redacted, or of a tag quarantined (named by it, or reached by
    // quarantined tags alone): refused by every tag and by its digest.
    let (app, r, image) = (cx.app.clone(), cx.r.clone(), cx.image.clone());
    if let Some(Some(no)) = blocking(move || withheld_manifest(&*app, &r, &image, &d)).await {
        return no;
    }
    let by_digest = re.starts_with("sha256:");
    let file = cx.r.store().path(&d);
    let read = async move { tokio::fs::read(file).await.ok() };
    let Some(resp) = manifest_reply(headers, head, by_digest, (&d, size, &mt), read).await else {
        return oci_err(
            StatusCode::NOT_FOUND,
            "MANIFEST_UNKNOWN",
            "missing from the store",
        );
    };
    // A pull, as Docker Hub counts one: a GET of the manifest a tag names
    // (by the tag, or by its digest as docker asks after a HEAD), not of
    // the platform's manifest an index leads to. A client that has the
    // manifest already only asks with HEAD, or is answered 304, and is
    // not counted.
    if !head && resp.status() == StatusCode::OK {
        let tag = if re.starts_with("sha256:") {
            let (app, r, image) = (cx.app.clone(), cx.r.clone(), cx.image.clone());
            blocking(move || tag_of(&*app, &r, &image, &d))
                .await
                .flatten()
        } else {
            Some(re.to_string())
        };
        if let Some(tag) = tag {
            cx.app.downloaded(resp.status(), &cx.r, &cx.image, &tag);
        }
    }
    resp
}

/// The answer where the held changes could not be read: the server's
/// failure (`e`, logged), refused.
fn held_unread(app: &dyn Host, e: &pkgpod_engine::Error) -> Response {
    let st = app
        .failed(e)
        .map_or(StatusCode::INTERNAL_SERVER_ERROR, |f| f.status());
    oci_err(st, "UNKNOWN", "what is held for review could not be read")
}

/// The held change that alone names manifest `d` of `image` in hosted
/// repository `r`, and what it puts there: one that puts it (a push by
/// its digest held), or keeps it for the tag it moves ([`crate::Oci`]'s
/// gate input), where no tag of the current version reaches it. Such a
/// manifest is not pulled by its digest until the change is released
/// (once rejected, one a digest push put is not here until it is pushed
/// again: [`brought_alone`]). What a tag reaches is known without a
/// query (as the version's root is); the rest reads the held changes,
/// and where they cannot be read, is refused (the answer). Blocks.
pub(super) fn held_for(
    app: &dyn Host,
    r: &RepoInfo,
    image: &str,
    d: &Digest,
) -> Result<Option<(i64, Entry)>, Response> {
    if referenced(app, r)
        .reached
        .get(image)
        .is_some_and(|m| m.contains(d))
    {
        return Ok(None);
    }
    let want = manifest_path(image, d);
    let held = app
        .engine()
        .held_changes(r.id)
        .map_err(|e| held_unread(app, &e))?;
    Ok(held.iter().find_map(|h| {
        h.changes.iter().find_map(|c| match &c.new {
            Some(e @ Entry::Blob { .. }) if c.path == want => Some((h.id, e.clone())),
            _ => None,
        })
    }))
}

/// The manifests of `image` that held changes alone name in a version
/// whose images are `im`, each with the first such change's id: put or
/// kept by one of `held` ([`held_for`]), where no tag of the version
/// reaches them.
pub(super) fn held_only(
    held: &[pkgpod_engine::held::Held],
    im: &Images,
    image: &str,
) -> HashMap<Digest, i64> {
    let served = im.reachable(image);
    let mut out = HashMap::new();
    for h in held {
        for c in &h.changes {
            if let (Some(Entry::Blob { sha256, .. }), Some((i, crate::MANIFESTS, _))) =
                (&c.new, crate::split_path(&c.path))
                && i == image
                && !served.contains(sha256)
            {
                out.entry(*sha256).or_insert(h.id);
            }
        }
    }
    out
}

/// The held change that alone reaches blob `d` of hosted repository
/// `r` (a config, a layer, a manifest asked for as a blob): one a
/// manifest of which names it, where no manifest a tag of the current
/// version reaches does ([`Refs::tagged`]: a layer a served image
/// shares is served). What a tag reaches is known without a query; the
/// rest reads the held changes once, and where they cannot be read, is
/// refused (the answer). Blocks.
pub(super) fn blob_held_for(
    app: &dyn Host,
    r: &RepoInfo,
    d: &Digest,
) -> Result<Option<i64>, Response> {
    if referenced(app, r).tagged.contains(d) {
        return Ok(None);
    }
    let held = app
        .engine()
        .held_changes(r.id)
        .map_err(|e| held_unread(app, &e))?;
    Ok(held
        .iter()
        .find(|h| {
            h.changes
                .iter()
                .any(|c| match (&c.new, crate::split_path(&c.path)) {
                    (Some(Entry::Blob { sha256, meta, .. }), Some((_, crate::MANIFESTS, _))) => {
                        sha256 == d || Parsed::from_meta(meta).blobs.contains(d)
                    }
                    _ => false,
                })
        })
        .map(|h| h.id))
}

/// The refusal of manifest `d` of `image` in hosted repository `r`, if
/// it is not served: redacted, or of a quarantined tag's image
/// ([`hosted_manifest`]). Blocks.
fn withheld_manifest(app: &dyn Host, r: &RepoInfo, image: &str, d: &Digest) -> Option<Response> {
    app.withheld(r, Some(d), None)
        .or_else(|| hosted_manifest(app, r, image, d))
}

/// The first tag of `image` that names the manifest `d`.
pub(super) fn tag_of(app: &dyn Host, r: &RepoInfo, image: &str, d: &Digest) -> Option<String> {
    let v = app.engine().current(r).ok()??;
    let objs = app.engine().objects();
    let Entry::Dir { id } = objs
        .resolve(&v.root, &format!("{image}/{}", crate::TAGS))
        .ok()??
    else {
        return None;
    };
    let want = manifest_path(image, d);
    objs.get(&id)
        .ok()?
        .iter()
        .find(|(_, e)| matches!(e, Entry::Ref { target } if *target == want))
        .map(|(tag, _)| tag.clone())
}

pub(super) async fn put_manifest(cx: &Ctx, re: &str, req: Request) -> Response {
    let ct = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let body = match body::to_bytes(req.into_body(), crate::MAX_MANIFEST + 1).await {
        Ok(b) if b.len() <= crate::MAX_MANIFEST => b,
        _ => {
            return oci_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                "SIZE_INVALID",
                "manifests are at most 4 MiB",
            );
        }
    };
    let parsed = match crate::parse_manifest(&body, ct.as_deref()) {
        Ok(p) => p,
        Err(e) => return oci_err(StatusCode::BAD_REQUEST, "MANIFEST_INVALID", e.to_string()),
    };
    let digest = Digest::of(&body);
    let tag = if re.starts_with("sha256:") {
        match parse_digest(re) {
            Ok(d) if d == digest => None,
            Ok(_) => {
                return oci_err(
                    StatusCode::BAD_REQUEST,
                    "DIGEST_INVALID",
                    "the body does not have the digest in the URL",
                );
            }
            Err(e) => return oci_err(StatusCode::BAD_REQUEST, "DIGEST_INVALID", e.to_string()),
        }
    } else {
        if let Err(e) = crate::check_tag(re) {
            return oci_err(StatusCode::BAD_REQUEST, "TAG_INVALID", e.to_string());
        }
        Some(re.to_string())
    };
    let (app, r, image, actor) = (
        cx.app.clone(),
        cx.r.clone(),
        cx.image.clone(),
        cx.caller.name().to_string(),
    );
    let name = cx.name.clone();
    let who = cx.caller.clone();
    let res = blocking(
        move || -> Result<Option<pkgpod_engine::Outcome>, Response> {
            // What it names must be here: blobs uploaded or referenced, an
            // index's children in the image, or pushed by digest and held
            // for review (taken into this push, which the checks judge
            // with them, so an index of children held is held as one).
            let held = held_children(&*app, &r, &image, &parsed.children)?;
            for b in &parsed.blobs {
                // keep(): the blob stays young until this manifest names it.
                if !has_blob(&*app, &r, b) || !r.store().keep(b) {
                    return Err(oci_err(
                        StatusCode::BAD_REQUEST,
                        "MANIFEST_BLOB_UNKNOWN",
                        format!("blob sha256:{} is not uploaded", b.hex()),
                    ));
                }
            }
            let store = r.store();
            let (d, size) = store.put_bytes(&body).map_err(|e| {
                let e = app.store_failed(&e);
                oci_err(e.status(), "UNKNOWN", e.to_string())
            })?;
            let meta = parsed.meta();
            let short = &d.hex()[..12];
            let summary = match &tag {
                Some(t) => format!("push {image}:{t} (sha256:{short})"),
                None => format!("push {image}@sha256:{short}"),
            };
            // Into the repository the request found, not one made again
            // under its name since.
            let by = pkgpod_engine::Actor {
                name: &actor,
                reads: None,
                admin: who.admin(&r),
            };
            let out = app.engine().change(&r, by, |_, e| {
                e.set_origin(pkgpod_engine::Origin::Upload);
                for c in &parsed.children {
                    let at = manifest_path(&image, c);
                    if e.get(&at)?.is_some() {
                        continue;
                    }
                    match held.get(&at) {
                        Some(x) => e.put(&at, x.clone())?,
                        None => {
                            return Err(pkgpod_engine::Error::NotFound(format!(
                                "MANIFEST_UNKNOWN: the index lists sha256:{}, which is not pushed",
                                c.hex()
                            )));
                        }
                    }
                }
                e.put(
                    &manifest_path(&image, &d),
                    Entry::blob(d, size, meta.clone()),
                )?;
                if let Some(t) = &tag {
                    e.put(
                        &tag_path(&image, t),
                        Entry::Ref {
                            target: manifest_path(&image, &d),
                        },
                    )?;
                }
                Ok(summary.clone())
            });
            match out {
                Ok(o) => {
                    // The same manifest at the same tag again changes
                    // nothing: no row.
                    if o.version.is_some() {
                        app.audit_in(&actor, "push", &r, &o.summary);
                    }
                    // Pushed again: served again, where a held change's
                    // end that brought it alone refused it.
                    if let Err(f) = pushed_again(&*app, &r, &d) {
                        return Err(oci_err(f.status(), "UNKNOWN", f.to_string()));
                    }
                    Ok(o.held.is_some().then_some(o))
                }
                Err(pkgpod_engine::Error::NotFound(m)) if m.starts_with("MANIFEST_UNKNOWN") => {
                    Err(oci_err(
                        StatusCode::BAD_REQUEST,
                        "MANIFEST_UNKNOWN",
                        m.trim_start_matches("MANIFEST_UNKNOWN: "),
                    ))
                }
                Err(pkgpod_engine::Error::Deleted(m)) => {
                    Err(oci_err(StatusCode::NOT_FOUND, "NAME_UNKNOWN", m))
                }
                // A tag the repository keeps (immutable_tags), a name it
                // gives its admins, a hook's reject: refused as it is.
                Err(pkgpod_engine::Error::Conflict(m)) => {
                    Err(oci_err(StatusCode::CONFLICT, "DENIED", m))
                }
                Err(e) => Err(match app.failed(&e) {
                    Some(f) => oci_err(f.status(), "UNKNOWN", f.to_string()),
                    None => oci_err(StatusCode::BAD_REQUEST, "MANIFEST_INVALID", e.to_string()),
                }),
            }
        },
    )
    .await;
    match res {
        // Held for review: answered as a push is, as docker and helm take
        // no other answer for one, with the held change's id. The tag is
        // not moved, nor the manifest pulled by its digest, until it is
        // released.
        Some(Ok(held)) => {
            let digest = format!("sha256:{}", digest.hex());
            let mut resp = reply(StatusCode::CREATED);
            set(
                &mut resp,
                "Location",
                &format!("/v2/{name}/manifests/{digest}"),
            );
            set(&mut resp, "Docker-Content-Digest", &digest);
            if let Some(s) = parsed_subject(&cx.r, &digest) {
                set(&mut resp, "OCI-Subject", &s);
            }
            if let Some(o) = &held {
                pkgpod_proto::reply::set_held(&mut resp, o);
            }
            resp
        }
        Some(Err(r)) => r,
        None => oci_err(StatusCode::INTERNAL_SERVER_ERROR, "UNKNOWN", "failed"),
    }
}

/// The manifests among `children` of `image` (an index's) that held
/// changes of hosted repository `r` put, by their path: pushed by their
/// digest and held for review. Where the held changes cannot be read,
/// refused (the answer). Blocks.
fn held_children(
    app: &dyn Host,
    r: &RepoInfo,
    image: &str,
    children: &[Digest],
) -> Result<HashMap<String, Entry>, Response> {
    let mut out = HashMap::new();
    if children.is_empty() {
        return Ok(out);
    }
    let want: HashSet<String> = children.iter().map(|c| manifest_path(image, c)).collect();
    let held = app
        .engine()
        .held_changes(r.id)
        .map_err(|e| held_unread(app, &e))?;
    for c in held.iter().flat_map(|h| &h.changes) {
        if let Some(e @ Entry::Blob { .. }) = &c.new
            && want.contains(&c.path)
        {
            out.entry(c.path.clone()).or_insert_with(|| e.clone());
        }
    }
    Ok(out)
}

/// The subject of a stored manifest, for the OCI-Subject header.
pub(super) fn parsed_subject(r: &RepoInfo, digest: &str) -> Option<String> {
    let d = parse_digest(digest).ok()?;
    let body = r.store().read(&d).ok()?;
    let p = crate::parse_manifest(&body, None).ok()?;
    p.subject.map(|s| format!("sha256:{}", s.hex()))
}

pub(super) async fn delete_manifest(cx: &Ctx, re: &str) -> Response {
    if let Err(r) = check_ref(re) {
        return r;
    }
    let (app, r, image, actor, re2) = (
        cx.app.clone(),
        cx.r.clone(),
        cx.image.clone(),
        cx.caller.name().to_string(),
        re.to_string(),
    );
    let who = cx.caller.clone();
    let res = blocking(move || {
        // As its push's: whether it administers the repository.
        let by = pkgpod_engine::Actor {
            name: &actor,
            reads: None,
            admin: who.admin(&r),
        };
        let out = app.engine().change(&r, by, |_, e| {
            if re2.starts_with("sha256:") {
                let d = parse_digest(&re2)?;
                let path = manifest_path(&image, &d);
                if !e.remove(&path)? {
                    return Err(pkgpod_engine::Error::NotFound(format!("{image}@{re2}")));
                }
                // Tags naming it go with it.
                for (t, entry) in e.list(&format!("{image}/{}", crate::TAGS))? {
                    if matches!(entry, Some(Entry::Ref { target }) if target == path) {
                        e.remove(&tag_path(&image, &t))?;
                    }
                }
                Ok(format!("delete {image}@{re2}"))
            } else {
                if !e.remove(&tag_path(&image, &re2))? {
                    return Err(pkgpod_engine::Error::NotFound(format!("{image}:{re2}")));
                }
                Ok(format!("untag {image}:{re2}"))
            }
        });
        if let Ok(o) = &out
            && o.version.is_some()
        {
            app.audit_in(&actor, "delete", &r, &o.summary);
        }
        out
    })
    .await;
    match res {
        Some(Ok(_)) => reply(StatusCode::ACCEPTED),
        Some(Err(pkgpod_engine::Error::NotFound(m))) => oci_err(
            StatusCode::NOT_FOUND,
            "MANIFEST_UNKNOWN",
            format!("{m} is not here"),
        ),
        Some(Err(pkgpod_engine::Error::Deleted(m))) => {
            oci_err(StatusCode::NOT_FOUND, "NAME_UNKNOWN", m)
        }
        // The repository would not be whole without it (an index lists
        // it): a conflict, not a denial.
        Some(Err(pkgpod_engine::Error::Invalid(m))) => {
            oci_err(StatusCode::CONFLICT, "MANIFEST_INVALID", m)
        }
        // A tag the repository keeps (immutable_tags).
        Some(Err(pkgpod_engine::Error::Conflict(m))) => oci_err(StatusCode::CONFLICT, "DENIED", m),
        // The server's own failure is told in words that name no path.
        Some(Err(e)) => match cx.app.failed(&e) {
            Some(f) => oci_err(f.status(), "UNKNOWN", f.to_string()),
            None => oci_err(StatusCode::BAD_REQUEST, "DENIED", e.to_string()),
        },
        None => oci_err(StatusCode::INTERNAL_SERVER_ERROR, "UNKNOWN", "failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;
    use http::HeaderMap;

    /// The headers these tests look at, and the body.
    fn seen(r: Response) -> (u16, Vec<Option<String>>, Vec<u8>) {
        let h = |k: &str| r.headers().get(k).map(|v| v.to_str().unwrap().to_string());
        let heads = [
            "content-type",
            "content-length",
            "docker-content-digest",
            "etag",
            "cache-control",
            "docker-distribution-api-version",
        ]
        .map(h)
        .to_vec();
        let st = r.status().as_u16();
        let b = body::to_bytes(r.into_body(), 1 << 16)
            .now_or_never()
            .expect("ready")
            .unwrap();
        (st, heads, b.to_vec())
    }

    /// A manifest's answer, by a tag and by its digest, hosted or
    /// proxied alike: its ETag the digest; what a tag names revalidated
    /// (`no-cache`), what a digest names kept a year; a HEAD has the
    /// GET's headers without the bytes, which it does not read. An
    /// If-None-Match that names the ETag (weakly, among others, on lines
    /// of its own, or `*`) gets a 304 with the ETag, the lifetime and the
    /// digest, but no body nor a body's headers, by GET and HEAD alike,
    /// and the bytes are not read; another gets the manifest.
    #[test]
    fn oci_cache_a_manifest_is_revalidated_by_its_digest() {
        let bytes = br#"{"schemaVersion":2}"#.to_vec();
        let d = Digest::of(&bytes);
        let digest = format!("sha256:{}", d.hex());
        let etag = format!("\"{digest}\"");
        let mt = crate::OCI_MANIFEST;
        let ask = |inm: &[&str], head: bool, by_digest: bool| {
            let mut h = HeaderMap::new();
            for v in inm {
                h.append(header::IF_NONE_MATCH, HeaderValue::from_str(v).unwrap());
            }
            let read = {
                let bytes = bytes.clone();
                async move {
                    assert!(!head, "a HEAD reads no bytes");
                    Some(bytes)
                }
            };
            let m = (&d, bytes.len() as u64, mt);
            seen(
                manifest_reply(&h, head, by_digest, m, read)
                    .now_or_never()
                    .expect("ready")
                    .expect("read"),
            )
        };
        let s = |v: &str| Some(v.to_string());
        for by_digest in [false, true] {
            let life = if by_digest {
                pkgpod_proto::cache::IMMUTABLE
            } else {
                "no-cache"
            };
            let ok = vec![
                s(mt),
                s(&bytes.len().to_string()),
                s(&digest),
                s(&etag),
                s(life),
                s("registry/2.0"),
            ];
            assert_eq!(ask(&[], false, by_digest), (200, ok.clone(), bytes.clone()));
            assert_eq!(ask(&[], true, by_digest), (200, ok.clone(), vec![]));
            let other = ["\"sha256:00\"", "W/\"other\""];
            assert_eq!(
                ask(&other, false, by_digest),
                (200, ok.clone(), bytes.clone())
            );
            let not_modified = vec![None, None, s(&digest), s(&etag), s(life), s("registry/2.0")];
            let weak = format!("W/{etag}");
            let listed = format!("\"x\", {etag}");
            for inm in [
                vec![etag.as_str()],
                vec![weak.as_str()],
                vec![listed.as_str()],
                vec!["\"x\"", etag.as_str()],
                vec!["*"],
            ] {
                for head in [false, true] {
                    assert_eq!(
                        ask(&inm, head, by_digest),
                        (304, not_modified.clone(), vec![]),
                        "{inm:?} {head} {by_digest}"
                    );
                }
            }
        }
        // A 304 does not read the bytes; a GET that found none is None.
        let h =
            HeaderMap::from_iter([(header::IF_NONE_MATCH, HeaderValue::from_str(&etag).unwrap())]);
        let m = (&d, 1, mt);
        // Never ready: were it asked, the answer would not be either.
        let unread = std::future::pending();
        assert!(
            manifest_reply(&h, false, false, m, unread)
                .now_or_never()
                .expect("ready")
                .is_some()
        );
        let lost = std::future::ready(None);
        assert!(
            manifest_reply(&HeaderMap::new(), false, true, m, lost)
                .now_or_never()
                .expect("ready")
                .is_none()
        );
    }
}
