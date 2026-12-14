// SPDX-License-Identifier: AGPL-3.0-only

//! The registry API (SE-0292, version 1) of a Swift repository: a
//! package's releases, a release's metadata, its source archive and
//! manifests, identifiers by repository URL, publishing (a multipart
//! PUT), logging in. Every answer says `Content-Version: 1`. A label is
//! a read-only registry at `<repo>/@<label>/`. What it needs of the
//! server it runs in comes through pkgpod-proto's [`Host`]; the server
//! hands requests to [`handle`] once the rights their routes declare
//! ([`route`]) let them on, and words its refusals in the registry's
//! ([`Refusals`]).

use std::sync::Arc;

use base64::Engine as _;
use http::{HeaderValue, Method, StatusCode, header};
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{RepoInfo, Upload, Version};
use pkgpod_proto::body::{Request, Response};
use pkgpod_proto::form::Form;
use pkgpod_proto::host::Host;
use pkgpod_proto::route::{Label, Route, unlabelled};
use pkgpod_proto::{Caller, Need, Refusal, Refuse, Refused};
use serde_json::{Value, json};

fn versioned(mut r: Response) -> Response {
    r.headers_mut()
        .insert("Content-Version", HeaderValue::from_static("1"));
    r
}

fn reply(st: StatusCode, v: Value) -> Response {
    let mut r = pkgpod_proto::reply::json(st, &v);
    pkgpod_proto::cache::set(r.headers_mut(), pkgpod_proto::cache::Class::Answer, st);
    versioned(r)
}

fn problem(st: StatusCode, m: impl Into<String>) -> Response {
    let mut r = pkgpod_proto::reply::json(st, &json!({"detail": m.into()}));
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    versioned(r)
}

/// What a request declares to the server's rights gate, by its method
/// and its path (past a label, which every route takes): reads, but a
/// publish, which writes.
pub fn route(method: &Method, rel: &[String]) -> Route {
    let need = if *method == Method::PUT && unlabelled(rel).len() == 3 {
        Need::WRITE
    } else {
        Need::READ
    };
    Route::new(need).label(Label::Leading)
}

/// The registry's words for the gate's refusals: problem details, a
/// 401 with its Bearer challenge; a logged-in caller without a role is
/// told the registry is not there as anything else not there is.
pub struct Refusals;

impl Refuse for Refusals {
    fn challenge(&self, _repo: &RepoInfo) -> Option<&'static str> {
        Some("Bearer realm=\"pkgpod\"")
    }

    fn refusal(&self, r: &Refused<'_>) -> Response {
        let st = pkgpod_proto::refuse::status(r.why);
        match r.why {
            Refusal::Unauthenticated => problem(st, "authentication required"),
            Refusal::Forbidden => problem(st, format!("no write access to {}", r.repo.name)),
            Refusal::LabelReadOnly => problem(st, "a labelled version is read-only"),
            Refusal::Hidden | Refusal::ReadThrough => pkgpod_proto::refuse::server(r),
        }
    }
}

pub struct Ask {
    pub repo: RepoInfo,
    pub version: Option<Version>,
    pub rel: Vec<String>,
    pub base: String,
    pub caller: Caller,
}

/// The releases of `scope/name` (lower case): (version, sha256, size,
/// metadata), oldest first.
async fn releases(
    app: &Arc<dyn Host>,
    v: &Option<Version>,
    scope: &str,
    name: &str,
) -> Vec<(semver::Version, pkgpod_base::Digest, u64, Value)> {
    let Some(v) = v.clone() else {
        return Vec::new();
    };
    if crate::check_scope(scope).is_err() || crate::check_name(name).is_err() {
        return Vec::new();
    }
    let (app2, prefix) = (app.clone(), format!("{scope}/{name}"));
    let mut out = pkgpod_proto::client::spawn_blocking(move || {
        app2.engine()
            .objects()
            .walk(&v.root, &prefix)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Entry::Blob { sha256, size, meta } => Some((
                    semver::Version::parse(meta["version"].as_str()?).ok()?,
                    sha256,
                    size,
                    meta,
                )),
                _ => None,
            })
            .collect::<Vec<_>>()
    })
    .await
    .unwrap_or_default();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

pub async fn handle(app: Arc<dyn Host>, a: Ask, req: Request) -> Response {
    let method = req.method().clone();
    // Scope and name match in any case; a release version (the third
    // segment) is compared as it is spelt, as semver orders it.
    let r: Vec<String> = a
        .rel
        .iter()
        .enumerate()
        .map(|(i, s)| {
            if i == 2 {
                s.clone()
            } else {
                s.to_ascii_lowercase()
            }
        })
        .collect();
    let r: Vec<&str> = r.iter().map(String::as_str).collect();
    let base = a.base.clone();
    let get = matches!(method, Method::GET | Method::HEAD);
    match (&method, r.as_slice()) {
        // Logging in: the token works.
        (&Method::POST, [] | ["login"]) => versioned(pkgpod_proto::reply::status(StatusCode::OK)),
        (_, ["identifiers"]) if get => {
            let q = pkgpod_proto::query::params(req.uri().query().unwrap_or(""));
            let want = q
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            // One `.git` off, as a clone's URL has it.
            let norm = |u: &str| {
                let u = u.trim().trim_end_matches('/');
                u.strip_suffix(".git").unwrap_or(u).to_ascii_lowercase()
            };
            let want = norm(&want);
            // No URL is no package's.
            if want.is_empty() {
                return problem(StatusCode::BAD_REQUEST, "give the repository URL: ?url=");
            }
            let Some(v) = a.version.clone() else {
                return problem(StatusCode::NOT_FOUND, "no identifiers");
            };
            let app2 = app.clone();
            let ids: Vec<String> = pkgpod_proto::client::spawn_blocking(move || {
                let mut ids = Vec::new();
                for (_, e) in app2
                    .engine()
                    .objects()
                    .walk(&v.root, "")
                    .unwrap_or_default()
                {
                    if let Entry::Blob { meta, .. } = e
                        && meta["metadata"]["repositoryURLs"]
                            .as_array()
                            .is_some_and(|u| {
                                u.iter()
                                    .any(|x| x.as_str().is_some_and(|x| norm(x) == want))
                            })
                    {
                        let id = format!(
                            "{}.{}",
                            meta["scope"].as_str().unwrap_or(""),
                            meta["name"].as_str().unwrap_or("")
                        );
                        if !ids.contains(&id) {
                            ids.push(id);
                        }
                    }
                }
                ids
            })
            .await
            .unwrap_or_default();
            if ids.is_empty() {
                return problem(StatusCode::NOT_FOUND, "no package has that repository URL");
            }
            reply(StatusCode::OK, json!({"identifiers": ids}))
        }
        (_, [scope, name]) if get => {
            let rs = releases(&app, &a.version, scope, name).await;
            let Some((latest, ..)) = rs.last() else {
                return problem(StatusCode::NOT_FOUND, format!("{scope}.{name} not found"));
            };
            let url = |v: &semver::Version| format!("{base}{scope}/{name}/{v}");
            let mut resp = reply(
                StatusCode::OK,
                json!({"releases": rs.iter().map(|(v, ..)| (v.to_string(), json!({"url": url(v)}))).collect::<serde_json::Map<String, Value>>()}),
            );
            if let Ok(h) =
                HeaderValue::from_str(&format!("<{}>; rel=\"latest-version\"", url(latest)))
            {
                resp.headers_mut().insert(header::LINK, h);
            }
            resp
        }
        (_, [scope, name, file]) if get && file.ends_with(".zip") => {
            let ver = file.strip_suffix(".zip").unwrap_or(file);
            let rs = releases(&app, &a.version, scope, name).await;
            let Some((v, sha, _, meta)) = rs.iter().find(|x| x.0.to_string() == ver) else {
                return problem(
                    StatusCode::NOT_FOUND,
                    format!("{scope}.{name} {ver} not found"),
                );
            };
            // Counted for the release by its path: releases of the same
            // bytes each keep their own.
            let path = format!(
                "{scope}/{name}/{}.zip",
                meta["version"].as_str().unwrap_or(ver)
            );
            let mut resp = app
                .serve_counted(&a.repo, &path, a.repo.store().path(sha), *sha, file, req)
                .await;
            let h = resp.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/zip"),
            );
            let digest = base64::engine::general_purpose::STANDARD.encode(sha.0);
            if let Ok(d) = HeaderValue::from_str(&format!("sha-256={digest}")) {
                h.insert("Digest", d);
            }
            if let Ok(d) = HeaderValue::from_str(&format!(
                "attachment; filename=\"{}-{v}.zip\"",
                meta["name"].as_str().unwrap_or(name)
            )) {
                h.insert(header::CONTENT_DISPOSITION, d);
            }
            versioned(resp)
        }
        (_, [scope, name, ver]) if get => {
            let ver = ver.strip_suffix(".json").unwrap_or(ver);
            let rs = releases(&app, &a.version, scope, name).await;
            let Some((v, sha, size, meta)) = rs.iter().find(|x| x.0.to_string() == ver) else {
                return problem(
                    StatusCode::NOT_FOUND,
                    format!("{scope}.{name} {ver} not found"),
                );
            };
            reply(
                StatusCode::OK,
                json!({
                    "id": format!("{}.{}", meta["scope"].as_str().unwrap_or(scope), meta["name"].as_str().unwrap_or(name)),
                    "version": v.to_string(),
                    "resources": [{"name": "source-archive", "type": "application/zip", "checksum": sha.hex(), "size": size}],
                    "metadata": meta.get("metadata").cloned().unwrap_or(json!({})),
                    "publishedAt": crate::time(meta["time"].as_i64().unwrap_or(0)),
                }),
            )
        }
        (_, [scope, name, ver, "package.swift"]) if get => {
            let rs = releases(&app, &a.version, scope, name).await;
            let Some((_, _, _, meta)) = rs.iter().find(|x| x.0.to_string() == *ver) else {
                return problem(
                    StatusCode::NOT_FOUND,
                    format!("{scope}.{name} {ver} not found"),
                );
            };
            let q = pkgpod_proto::query::params(req.uri().query().unwrap_or(""));
            let manifests = meta["manifests"].as_object().cloned().unwrap_or_default();
            let want = q
                .get("swift-version")
                .and_then(Value::as_str)
                .map(|s| format!("Package@swift-{s}.swift"));
            // A Swift version without its own manifest is sent to the
            // unqualified one (303), as SE-0292 asks.
            if let Some(w) = &want
                && !manifests.contains_key(w)
            {
                let mut resp = versioned(pkgpod_proto::reply::status(StatusCode::SEE_OTHER));
                if let Ok(h) =
                    HeaderValue::from_str(&format!("{base}{scope}/{name}/{ver}/Package.swift"))
                {
                    resp.headers_mut().insert(header::LOCATION, h);
                }
                return resp;
            }
            let text = want
                .and_then(|w| manifests.get(&w).cloned())
                .or_else(|| manifests.get("Package.swift").cloned())
                .and_then(|v| v.as_str().map(String::from))
                .unwrap_or_default();
            let mut resp = pkgpod_proto::reply::text(StatusCode::OK, text);
            let h = resp.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/x-swift"),
            );
            // The other manifests, as alternates.
            let alts: Vec<String> = manifests
                .keys()
                .filter_map(|k| {
                    let v = k.strip_prefix("Package@swift-")?.strip_suffix(".swift")?;
                    Some(format!(
                        "<{base}{scope}/{name}/{ver}/Package.swift?swift-version={v}>; rel=\"alternate\"; filename=\"{k}\"; swift-tools-version=\"{v}\""
                    ))
                })
                .collect();
            if !alts.is_empty()
                && let Ok(l) = HeaderValue::from_str(&alts.join(", "))
            {
                h.insert(header::LINK, l);
            }
            versioned(resp)
        }
        (&Method::PUT, [_, _, ver]) => {
            // As published: the scope and name in their own case.
            let (scope, name) = (a.rel[0].clone(), a.rel[1].clone());
            publish(&app, &a, &scope, &name, ver, req).await
        }
        _ => problem(StatusCode::NOT_FOUND, "not found"),
    }
}

async fn publish(
    app: &Arc<dyn Host>,
    a: &Ask,
    scope: &str,
    name: &str,
    ver: &str,
    req: Request,
) -> Response {
    let mut m = match Form::of(req, pkgpod_proto::body::MAX_UPLOAD) {
        Ok(m) => m,
        Err(e) => return problem(StatusCode::BAD_REQUEST, format!("not a publication: {e}")),
    };
    let mut archive = None;
    let mut metadata = json!({});
    loop {
        match m.next_field().await {
            Ok(Some(f)) => match f.name().unwrap_or("") {
                "source-archive" => {
                    let stored = app.store_body(a.repo.store(), f.into_body(), crate::MAX_ARCHIVE);
                    match stored.await {
                        Ok(x) => archive = Some(x),
                        Err(e) => return problem(e.status(), e.to_string()),
                    }
                }
                "metadata" => match f.capped(pkgpod_proto::form::MAX_FIELD).await {
                    Ok(b) if !b.is_empty() => match serde_json::from_slice(&b) {
                        Ok(v) => metadata = v,
                        Err(e) => {
                            return problem(
                                StatusCode::UNPROCESSABLE_ENTITY,
                                format!("metadata: {e}"),
                            );
                        }
                    },
                    Ok(_) => {}
                    Err(e) => return problem(StatusCode::BAD_REQUEST, e),
                },
                "source-archive-signature" | "metadata-signature" => {
                    return problem(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "signed releases are not taken (yet): publish without a signing identity",
                    );
                }
                _ => {}
            },
            Ok(None) => break,
            Err(e) => return problem(StatusCode::BAD_REQUEST, e.to_string()),
        }
    }
    let Some((sha256, size)) = archive else {
        return problem(StatusCode::UNPROCESSABLE_ENTITY, "no source-archive");
    };
    let up = Upload {
        sha256,
        size,
        filename: None,
    };
    let params = json!({"scope": scope, "name": name, "version": ver, "metadata": metadata});
    // Into the repository the request found, not one made again under
    // its name since.
    let (app2, r, actor) = (app.clone(), a.repo.clone(), a.caller.name().to_string());
    let who = a.caller.clone();
    let res = pkgpod_proto::client::spawn_blocking(move || {
        let by = pkgpod_engine::Actor {
            name: &actor,
            reads: None,
            admin: who.admin(&r),
        };
        app2.engine()
            .upload(&r, &up, &params, by)
            // The same archive again changes nothing: no row.
            .inspect(|o| {
                if o.version.is_some() {
                    app2.audit_in(&actor, "publish", &r, &o.summary);
                }
            })
    })
    .await;
    match res {
        // Accepted, not published: where its review is, as SE-0292
        // asks of a 202.
        Ok(Ok(o)) if o.held.is_some() => {
            let mut r = versioned(pkgpod_proto::reply::held(&a.repo.name, &o).expect("held"));
            if let Some(id) = o.held
                && let Ok(h) =
                    HeaderValue::from_str(&pkgpod_proto::reply::held_path(&a.repo.name, id))
            {
                r.headers_mut().insert(header::LOCATION, h);
            }
            r
        }
        Ok(Ok(_)) => {
            let mut r = versioned(pkgpod_proto::reply::status(StatusCode::CREATED));
            // The release as kept: its version trimmed, as ingest takes it.
            let ver = ver.trim();
            if let Ok(h) = HeaderValue::from_str(&format!("{}{scope}/{name}/{ver}", a.base)) {
                r.headers_mut().insert(header::LOCATION, h);
            }
            r
        }
        Ok(Err(pkgpod_engine::Error::Conflict(m))) => problem(StatusCode::CONFLICT, m),
        Ok(Err(pkgpod_engine::Error::Deleted(m))) => problem(StatusCode::NOT_FOUND, m),
        // The server's own failure is told in words that name no path.
        Ok(Err(e)) => match app.failed(&e) {
            Some(f) => problem(f.status(), f.to_string()),
            None => problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
        },
        Err(_) => {
            let f = pkgpod_proto::Failed::default();
            problem(f.status(), f.to_string())
        }
    }
}
