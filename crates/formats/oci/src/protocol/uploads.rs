// SPDX-License-Identifier: AGPL-3.0-only

//! Blobs of a hosted repository: read, and uploaded (in chunks, in one request, mounted).

use super::*;

/// An upload in progress, of the repository it began in while that
/// lives: one made again under its name (with a larger id, as the
/// engine gives) does not know it.
pub(super) struct Session {
    /// The repository's name, and its id.
    repo: String,
    repo_id: i64,
    incoming: Incoming,
    size: u64,
    created: i64,
}

impl Session {
    /// Whether it is repository `r`'s.
    fn of(&self, r: &RepoInfo) -> bool {
        self.repo == r.name && self.repo_id == r.id
    }

    /// Whether it began in a repository of `r`'s name deleted before
    /// `r` was made: no repository's now.
    fn stale(&self, r: &RepoInfo) -> bool {
        self.repo == r.name && self.repo_id < r.id
    }
}

/// Session `id` of `sessions`, if it is repository `r`'s. One begun in
/// a deleted repository of r's name is dropped, as unknown as one never
/// begun; another repository's is left alone.
pub(super) fn session<'a>(
    sessions: &'a mut HashMap<String, Session>,
    id: &str,
    r: &RepoInfo,
) -> Option<&'a mut Session> {
    if sessions.get(id).is_some_and(|s| s.stale(r)) {
        sessions.remove(id);
    }
    sessions.get_mut(id).filter(|s| s.of(r))
}

pub(super) async fn get_blob(cx: &Ctx, d: &str, req: Request) -> Response {
    let Ok(dg) = parse_digest(d) else {
        return oci_err(StatusCode::BAD_REQUEST, "DIGEST_INVALID", format!("{d:?}"));
    };
    let (app, r) = (cx.app.clone(), cx.r.clone());
    // There; the held change that alone reaches it, if one does; not
    // redacted (refused at every address); not of a quarantined tag's
    // image alone; and named by a manifest, not uploaded alone.
    let found = blocking(move || {
        has_blob(&*app, &r, &dg).then(|| {
            (
                blob_held_for(&*app, &r, &dg),
                app.withheld(&r, Some(&dg), None),
                hosted_blob(&*app, &r, &dg),
                named(&*app, &r, &dg),
            )
        })
    })
    .await
    .flatten();
    let not_here = || {
        oci_err(
            StatusCode::NOT_FOUND,
            "BLOB_UNKNOWN",
            format!("{d} is not here"),
        )
    };
    let Some((held, withheld, quarantined, named)) = found else {
        return not_here();
    };
    let held = match held {
        Ok(held) => held,
        Err(no) => return no,
    };
    // Of an upload held for review, as its manifests are: refused to
    // who may not write (403 and the held change's id; a HEAD is told
    // it is not here), a writer answered as if it were not held.
    if let Some(id) = held {
        let vis = visibility(&*cx.app, &cx.r);
        if role_of(&cx.caller, &cx.r.name, vis).await < Some(Role::Write) {
            return match req.method() == Method::HEAD {
                true => not_here(),
                false => oci_err(
                    StatusCode::FORBIDDEN,
                    "DENIED",
                    format!("{}@{d} is held for review; id {id}", cx.name),
                ),
            };
        }
    }
    // Uploaded, but named by no manifest of the repository (none pushed
    // yet, or one the checks refused): not here to who may not write, as
    // it was never published (docker asks a writer whether each layer
    // is here before it pushes it).
    if !named {
        let vis = visibility(&*cx.app, &cx.r);
        if role_of(&cx.caller, &cx.r.name, vis).await < Some(Role::Write) {
            return not_here();
        }
    }
    if let Some(no) = withheld {
        return no;
    }
    // Of a quarantined tag's image alone: refused, but to a HEAD of who
    // may write, told it is here (docker asks so of each layer of an
    // image it pushes: a fixed image sharing them is pushed).
    if let Some(no) = quarantined {
        let head = req.method() == Method::HEAD;
        let vis = visibility(&*cx.app, &cx.r);
        if !head || role_of(&cx.caller, &cx.r.name, vis).await < Some(Role::Write) {
            return no;
        }
    }
    let resp = cx.app.serve_blob(cx.r.store().path(&dg), dg, req).await;
    blob_reply(resp, &dg)
}

/// Blob `d` as the server served it (`resp`: ranges, validators), of a
/// hosted repository or a proxy alike: the blob, a part of it or a 304
/// gets its digest and its lifetime ([`lifetime`]: named by its
/// content, a year), the blob and a part a type too; anything else
/// stays as it is (a blob the store lost is kept by no cache).
pub(super) fn blob_reply(mut resp: Response, d: &Digest) -> Response {
    let st = resp.status();
    set(&mut resp, "Docker-Distribution-API-Version", "registry/2.0");
    if st.is_success() || st == StatusCode::NOT_MODIFIED {
        set(
            &mut resp,
            "Docker-Content-Digest",
            &format!("sha256:{}", d.hex()),
        );
        set(&mut resp, "Cache-Control", lifetime(true));
    }
    if st.is_success() {
        set(&mut resp, "Content-Type", "application/octet-stream");
    }
    resp
}

pub(super) fn session_id() -> String {
    pkgpod_base::random_hex(16)
}

pub(super) fn upload_reply(st: StatusCode, name: &str, id: &str, size: u64) -> Response {
    let mut r = reply(st);
    set(
        &mut r,
        "Location",
        &format!("/v2/{name}/blobs/uploads/{id}"),
    );
    set(&mut r, "Docker-Upload-UUID", id);
    set(&mut r, "Range", &format!("0-{}", size.saturating_sub(1)));
    set(&mut r, "Content-Length", "0");
    r
}

pub(super) fn blob_created(name: &str, d: &Digest) -> Response {
    let digest = format!("sha256:{}", d.hex());
    let mut r = reply(StatusCode::CREATED);
    set(&mut r, "Location", &format!("/v2/{name}/blobs/{digest}"));
    set(&mut r, "Docker-Content-Digest", &digest);
    set(&mut r, "Content-Length", "0");
    r
}

pub(super) async fn start_upload(cx: &Ctx, req: Request) -> Response {
    let q = query(req.uri().query().unwrap_or(""));
    // Mount from another repository the caller may read.
    if let (Some(m), Some(from)) = (q.get("mount"), q.get("from"))
        && let Ok(d) = parse_digest(m)
        && let Some(r) = mount(cx, &d, from).await
    {
        return r;
    }
    if let Some(dg) = q.get("digest") {
        // Monolithic: the blob is the body.
        let Ok(d) = parse_digest(dg) else {
            return oci_err(StatusCode::BAD_REQUEST, "DIGEST_INVALID", dg.clone());
        };
        return match cx
            .app
            .store_body(cx.r.store(), req.into_body(), MAX_BLOB)
            .await
        {
            Ok((got, _)) if got == d => match record_upload(cx, &d).await {
                Ok(()) => blob_created(&cx.name, &d),
                Err(r) => r,
            },
            Ok(_) => oci_err(
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                "the body does not have that digest",
            ),
            // The store's failure is no fault of the upload's.
            Err(e) => oci_err(
                e.status(),
                if e.is_client() {
                    "BLOB_UPLOAD_INVALID"
                } else {
                    "UNKNOWN"
                },
                e.to_string(),
            ),
        };
    }
    let store = cx.r.store();
    let Some(Ok(inc)) = blocking(move || store.incoming()).await else {
        return oci_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "UNKNOWN",
            "cannot start an upload",
        );
    };
    let id = session_id();
    let now = pkgpod_base::now();
    let mut s = cx
        .app
        .state()
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    // Dropped: the expired, and those begun in a deleted repository of
    // this one's name.
    s.retain(|_, x| now - x.created < SESSION_TTL && !x.stale(&cx.r));
    // Each open upload holds a file: bounded per repository and in all.
    if s.len() >= MAX_SESSIONS || s.values().filter(|x| x.of(&cx.r)).count() >= MAX_SESSIONS_REPO {
        return oci_err(
            StatusCode::TOO_MANY_REQUESTS,
            "TOOMANYREQUESTS",
            "too many uploads in progress; try again",
        );
    }
    s.insert(
        id.clone(),
        Session {
            repo: cx.r.name.clone(),
            repo_id: cx.r.id,
            incoming: inc,
            size: 0,
            created: now,
        },
    );
    upload_reply(StatusCode::ACCEPTED, &cx.name, &id, 0)
}

pub(super) async fn mount(cx: &Ctx, d: &Digest, from: &str) -> Option<Response> {
    let segs: Vec<String> = from.split('/').map(String::from).collect();
    // `from` is a name on the same registry: the repository it names on
    // this host, as the request's own name is found (a registry at
    // another host's root does not hold it).
    let src = cx.names.registry(&cx.host, &segs).map(|x| x.0)?;
    let src_r = cx.app.engine().repo(&src).ok()?;
    let role = role_of(&cx.caller, &src, super::visibility(&*cx.app, &src_r)).await?;
    // Not one `src` does not serve the caller: redacted there, of a
    // quarantined tag's image alone, or, to who may not write it, one a
    // held change alone reaches or one no manifest names (a mount would
    // serve it from here).
    let (app, d2, src_r2) = (cx.app.clone(), *d, src_r.clone());
    let served = move || {
        has_blob(&*app, &src_r2, &d2)
            && app.withheld(&src_r2, Some(&d2), None).is_none()
            && hosted_blob(&*app, &src_r2, &d2).is_none()
            && (role >= Role::Write
                || (matches!(blob_held_for(&*app, &src_r2, &d2), Ok(None))
                    && named(&*app, &src_r2, &d2)))
    };
    if blocking(served).await != Some(true) {
        return None;
    }
    // Another storage's: copied, over a copy marked damaged too; bytes
    // not of `d` are not taken.
    let (dst, srcp) = (cx.r.store(), src_r.store().path(d));
    if !dst.keep(d) {
        blocking(move || dst.put_copy(&srcp, &d2)).await?.ok()?;
    }
    // Mounted, but not recorded: an error, not a new upload.
    Some(match record_upload(cx, d).await {
        Ok(()) => blob_created(&cx.name, d),
        Err(r) => r,
    })
}

/// Appends a request body to session `id`; the session's size after.
pub(super) async fn append(cx: &Ctx, id: &str, req: Request) -> Result<u64, Response> {
    let range_start = req
        .headers()
        .get(header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.trim()
                .trim_start_matches("bytes ")
                .split('-')
                .next()?
                .parse::<u64>()
                .ok()
        });
    // Taken out while the body comes, put back after.
    let mut s = {
        let mut map = cx
            .app
            .state()
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let its = session(&mut map, id, &cx.r).is_some();
        match its.then(|| map.remove(id)).flatten() {
            Some(s) => s,
            None => return Err(oci_err(StatusCode::NOT_FOUND, "BLOB_UPLOAD_UNKNOWN", id)),
        }
    };
    let put_back = |s: Session| {
        cx.app
            .state()
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.to_string(), s);
    };
    if let Some(start) = range_start
        && start != s.size
    {
        let size = s.size;
        put_back(s);
        let mut r = oci_err(
            StatusCode::RANGE_NOT_SATISFIABLE,
            "BLOB_UPLOAD_INVALID",
            "out of order",
        );
        set(&mut r, "Range", &format!("0-{}", size.saturating_sub(1)));
        return Err(r);
    }
    let mut stream = http_body_util::BodyExt::into_data_stream(req.into_body());
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(c) => c,
            Err(e) => {
                put_back(s);
                return Err(oci_err(
                    StatusCode::BAD_REQUEST,
                    "BLOB_UPLOAD_INVALID",
                    e.to_string(),
                ));
            }
        };
        s.size += chunk.len() as u64;
        if s.size > MAX_BLOB {
            return Err(oci_err(
                StatusCode::BAD_REQUEST,
                "BLOB_UPLOAD_INVALID",
                "cannot take the data",
            ));
        }
        // The store's failure, not the upload's.
        if let Err(e) = s.incoming.write_all(&chunk) {
            let e = cx
                .app
                .store_failed(&pkgpod_base::Error::io(s.incoming.path(), e));
            return Err(oci_err(e.status(), "UNKNOWN", e.to_string()));
        }
    }
    let size = s.size;
    put_back(s);
    Ok(size)
}

pub(super) async fn patch_upload(cx: &Ctx, id: &str, req: Request) -> Response {
    match append(cx, id, req).await {
        Ok(size) => upload_reply(StatusCode::ACCEPTED, &cx.name, id, size),
        Err(r) => r,
    }
}

pub(super) async fn finish_upload(cx: &Ctx, id: &str, req: Request) -> Response {
    let q = query(req.uri().query().unwrap_or(""));
    let Some(Ok(d)) = q.get("digest").map(|d| parse_digest(d)) else {
        return oci_err(
            StatusCode::BAD_REQUEST,
            "DIGEST_INVALID",
            "PUT needs ?digest=sha256:...",
        );
    };
    // A last chunk may come with the PUT.
    if let Err(r) = append(cx, id, req).await {
        return r;
    }
    let Some(s) = cx
        .app
        .state()
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(id)
    else {
        return oci_err(StatusCode::NOT_FOUND, "BLOB_UPLOAD_UNKNOWN", id);
    };
    let store = cx.r.store();
    match blocking(move || store.commit(s.incoming, Some(&d))).await {
        Some(Ok(_)) => match record_upload(cx, &d).await {
            Ok(()) => blob_created(&cx.name, &d),
            Err(r) => r,
        },
        Some(Err(pkgpod_base::Error::Invalid(m))) => {
            oci_err(StatusCode::BAD_REQUEST, "DIGEST_INVALID", m)
        }
        // The store's failure, which names a path of its own.
        Some(Err(e)) => {
            let e = cx.app.store_failed(&e);
            oci_err(e.status(), "UNKNOWN", e.to_string())
        }
        None => oci_err(StatusCode::INTERNAL_SERVER_ERROR, "UNKNOWN", "failed"),
    }
}

pub(super) fn upload_status(cx: &Ctx, id: &str) -> Response {
    let mut map = cx
        .app
        .state()
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    match session(&mut map, id, &cx.r) {
        Some(s) => upload_reply(StatusCode::NO_CONTENT, &cx.name, id, s.size),
        None => oci_err(StatusCode::NOT_FOUND, "BLOB_UPLOAD_UNKNOWN", id),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(id: i64, name: &str) -> RepoInfo {
        RepoInfo {
            id,
            name: name.into(),
            format: "oci".into(),
            kind: Kind::Hosted,
            storage: "default".into(),
            storage_path: Default::default(),
            settings: json!({}),
            current: None,
            created: 0,
        }
    }

    /// A session is the repository's it began in: one begun in a
    /// deleted repository of the name is dropped when the one made
    /// again asks for it; one of the new one is left alone when a
    /// request that found the deleted one (before the delete) asks, and
    /// so is another repository's.
    #[test]
    fn a_session_is_one_repositorys() {
        let dir = std::env::temp_dir().join(format!("pkgpod-oci-sessions-{}", std::process::id()));
        let store = pkgpod_base::store::Store::new(dir.clone());
        let (old, new, other) = (repo(1, "img"), repo(2, "img"), repo(3, "other"));
        let begun = |r: &RepoInfo| Session {
            repo: r.name.clone(),
            repo_id: r.id,
            incoming: store.incoming().unwrap(),
            size: 0,
            created: 0,
        };
        let mut m = HashMap::from([
            ("a".to_string(), begun(&old)),
            ("b".to_string(), begun(&new)),
        ]);
        assert!(
            session(&mut m, "a", &other).is_none(),
            "another repository's"
        );
        assert!(session(&mut m, "b", &old).is_none(), "the new one's");
        assert_eq!(m.len(), 2, "both left");
        assert!(session(&mut m, "a", &old).is_some());
        assert!(session(&mut m, "a", &new).is_none());
        assert!(!m.contains_key("a"), "dropped");
        assert!(session(&mut m, "a", &old).is_none(), "gone");
        assert!(session(&mut m, "b", &new).is_some());
        drop(m);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A blob as the server served it gets its digest and is kept a
    /// year (named by its content), its part and a 304 too, which has no
    /// type; a blob the store lost keeps its `no-store`, and a refused
    /// range is not kept.
    #[test]
    fn oci_cache_a_blob_is_kept_a_year() {
        let d = Digest::of(b"layer");
        let digest = format!("sha256:{}", d.hex());
        let served = |st: StatusCode, cc: Option<&'static str>| {
            let mut r = pkgpod_proto::reply::status(st);
            if let Some(v) = cc {
                r.headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static(v));
            }
            let r = blob_reply(r, &d);
            let h = |k: &str| r.headers().get(k).map(|v| v.to_str().unwrap().to_string());
            (
                h("cache-control"),
                h("docker-content-digest"),
                h("content-type"),
            )
        };
        let s = |v: &str| Some(v.to_string());
        let year = s(pkgpod_proto::cache::IMMUTABLE);
        let hour = Some("public, max-age=3600");
        for st in [StatusCode::OK, StatusCode::PARTIAL_CONTENT] {
            assert_eq!(
                served(st, hour),
                (year.clone(), s(&digest), s("application/octet-stream")),
                "{st}"
            );
        }
        assert_eq!(
            served(StatusCode::NOT_MODIFIED, hour),
            (year.clone(), s(&digest), None)
        );
        assert_eq!(
            served(StatusCode::INTERNAL_SERVER_ERROR, Some("no-store")),
            (s("no-store"), None, None)
        );
        assert_eq!(
            served(StatusCode::RANGE_NOT_SATISFIABLE, None),
            (None, None, None)
        );
    }
}
