// SPDX-License-Identifier: AGPL-3.0-only

//! ChartMuseum's API of a Helm repository, as `helm cm-push` and CI
//! scripts use it: `POST api/charts` (the chart as a form's "chart" field
//! or the body; `?force` replaces a version), `GET api/charts`,
//! `api/charts/<name>`, `api/charts/<name>/<version>`, and `DELETE
//! api/charts/<name>/<version>`. What helm reads (index.yaml, charts) is
//! the served tree.
//!
//! The server hands here the requests [`is_api`] says are the API's,
//! once the rights their routes declare ([`route`]) let them on, and
//! words its refusals in the API's ([`Refusals`]); what it needs of
//! the server comes through pkgpod-proto's [`Host`].

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::MAX_CHART;
use http::{Method, StatusCode, header};
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{RepoInfo, Upload, Version};
use pkgpod_proto::body::{Request, Response};
use pkgpod_proto::form::Form;
use pkgpod_proto::host::Host;
use pkgpod_proto::route::Route;
use pkgpod_proto::{Caller, Failed, Need, Refuse, Refused};
use serde_json::{Map, Value, json};

fn reply(st: StatusCode, v: Value) -> Response {
    pkgpod_proto::reply::json(st, &v)
}

fn error(st: StatusCode, m: impl Into<String>) -> Response {
    reply(st, json!({"error": m.into()}))
}

/// What a read of the API finds, made for request `req`: asked for
/// again each time, with a strong ETag of its bytes, an If-None-Match
/// that names it answered 304.
fn document(req: &Request, v: &Value) -> Response {
    let head = req.method() == Method::HEAD;
    pkgpod_proto::reply::document(req.headers(), head, "application/json", v.to_string())
}

/// Whether `rel` is the API's.
pub fn is_api(rel: &[String]) -> bool {
    rel.len() >= 2 && rel[0] == "api" && rel[1] == "charts"
}

/// What a request of the API declares to the server's rights gate: a
/// read needs read, anything else writes. Its path takes no label (a
/// labelled one is not the API's).
pub fn route(method: &Method) -> Route {
    Route::new(if matches!(*method, Method::GET | Method::HEAD) {
        Need::READ
    } else {
        Need::WRITE
    })
}

/// The API's words for the gate's refusals: one for all (but a caller
/// hidden the repository, told the server's 404), and a 401 with the
/// server's challenge (helm cm-push logs in with Basic).
pub struct Refusals;

impl Refuse for Refusals {
    fn refusal(&self, r: &Refused<'_>) -> Response {
        error(pkgpod_proto::refuse::status(r.why), "not allowed")
    }
}

/// A chart version as ChartMuseum lists it: Chart.yaml, created, digest
/// and its URL (relative to the repository).
fn version_doc(meta: &Value, sha: &pkgpod_base::Digest, file: &str) -> Value {
    let mut m = meta
        .get("chart")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let t = meta.get("time").and_then(Value::as_i64).unwrap_or(0);
    m.insert(
        "created".into(),
        json!(
            jiff::Timestamp::from_second(t)
                .map(|t| t.to_string())
                .unwrap_or_default()
        ),
    );
    m.insert("digest".into(), json!(sha.hex()));
    m.insert("urls".into(), json!([format!("charts/{file}")]));
    Value::Object(m)
}

/// A request of the API, as the server found it.
pub struct Ask {
    pub repo: RepoInfo,
    /// The repository's current version (a hosted repository has one
    /// from its creation, empty before its first chart).
    pub current: Option<Version>,
    /// The path below the repository, `api/charts` first.
    pub rel: Vec<String>,
    pub caller: Caller,
}

pub async fn handle(app: Arc<dyn Host>, a: Ask, req: Request) -> Response {
    let Ask {
        repo,
        current,
        rel,
        caller,
    } = a;
    let method = req.method().clone();
    let r: Vec<&str> = rel[2..].iter().map(String::as_str).collect();
    match (&method, r.as_slice()) {
        (&Method::POST, []) => push(&app, &repo, &caller, req).await,
        (m, path) if *m == Method::GET || *m == Method::HEAD => {
            let Some(v) = current else {
                return document(&req, &json!({}));
            };
            let app2 = app.clone();
            let prefix = path.first().map(|s| s.to_string()).unwrap_or_default();
            // A name that cannot be a path holds no chart; a tree that
            // cannot be read is an error, not a repository without charts.
            // Its failure is told in words that name no path.
            let leaves = pkgpod_proto::client::spawn_blocking(move || {
                match app2.engine().objects().walk(&v.root, &prefix) {
                    Err(pkgpod_engine::Error::Invalid(_)) => Ok(Vec::new()),
                    r => r.map_err(|e| app2.failed(&e).unwrap_or_default()),
                }
            })
            .await
            .unwrap_or_else(|_| Err(Failed::default()));
            let leaves = match leaves {
                Ok(l) => l,
                Err(f) => return error(f.status(), f.to_string()),
            };
            let mut by: BTreeMap<String, Vec<(semver::Version, Value)>> = BTreeMap::new();
            for (p, e) in &leaves {
                let Entry::Blob { sha256, meta, .. } = e else {
                    continue;
                };
                let file = p.rsplit('/').next().unwrap_or("");
                let name = meta["chart"]["name"].as_str().unwrap_or("").to_string();
                let v = meta["chart"]["version"].as_str().unwrap_or("");
                let sv = semver::Version::parse(v.trim_start_matches('v'))
                    .unwrap_or(semver::Version::new(0, 0, 0));
                by.entry(name)
                    .or_default()
                    .push((sv, version_doc(meta, sha256, file)));
            }
            // Each chart's versions newest first, as index.yaml lists
            // them (not by file name, 0.10.0 before 0.2.0).
            let all: Map<String, Value> = by
                .into_iter()
                .map(|(name, mut vs)| {
                    vs.sort_by(|a, b| b.0.cmp(&a.0));
                    (name, Value::Array(vs.into_iter().map(|x| x.1).collect()))
                })
                .collect();
            match path {
                [] => document(&req, &Value::Object(all)),
                [name] => match all.get(*name) {
                    Some(vs) => document(&req, vs),
                    None => error(StatusCode::NOT_FOUND, "chart not found"),
                },
                [name, version] => all
                    .get(*name)
                    .and_then(Value::as_array)
                    .and_then(|vs| vs.iter().find(|d| d["version"] == *version))
                    .map_or_else(
                        || error(StatusCode::NOT_FOUND, "chart version not found"),
                        |d| document(&req, d),
                    ),
                _ => error(StatusCode::NOT_FOUND, "not found"),
            }
        }
        (&Method::DELETE, [name, version]) => {
            let path = format!("{name}/{name}-{version}.tgz");
            let (app2, r, actor) = (app.clone(), repo.clone(), caller.name().to_string());
            let who = caller.clone();
            let res = pkgpod_proto::client::spawn_blocking(move || {
                // As its upload's: whether it administers the repository.
                let by = pkgpod_engine::Actor {
                    name: &actor,
                    reads: None,
                    admin: who.admin(&r),
                };
                app2.engine()
                    .change(&r, by, |_, e| {
                        if e.remove(&path)? {
                            Ok(format!("removed {path}"))
                        } else {
                            Err(pkgpod_engine::Error::NotFound(
                                "chart version not found".into(),
                            ))
                        }
                    })
                    .inspect(|o| app2.audit_in(&actor, "delete", &r, &o.summary))
            })
            .await;
            match res {
                Ok(Ok(_)) => reply(StatusCode::OK, json!({"deleted": true})),
                Ok(Err(pkgpod_engine::Error::NotFound(m) | pkgpod_engine::Error::Deleted(m))) => {
                    error(StatusCode::NOT_FOUND, m)
                }
                Ok(Err(e)) => engine_err(&*app, e),
                Err(_) => internal(),
            }
        }
        _ => error(StatusCode::NOT_FOUND, "not found"),
    }
}

async fn push(app: &Arc<dyn Host>, repo: &RepoInfo, caller: &Caller, req: Request) -> Response {
    // ?force (as cm-push sends it, bare or empty) or a true value, as
    // the upload's replace takes it; not ?force=false, ?force=0, ...
    let force = pkgpod_proto::query::params(req.uri().query().unwrap_or(""))
        .get("force")
        .and_then(Value::as_str)
        .is_some_and(|v| {
            ["", "true", "1", "yes", "on"]
                .iter()
                .any(|t| v.eq_ignore_ascii_case(t))
        });
    // The media type, whatever its case, parameters aside.
    let multipart = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|c| {
            c.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("multipart/form-data")
        });
    let stored = if multipart {
        let mut m = match Form::of(req, pkgpod_proto::body::MAX_UPLOAD) {
            Ok(m) => m,
            Err(e) => return error(StatusCode::BAD_REQUEST, e.to_string()),
        };
        let mut found = None;
        loop {
            match m.next_field().await {
                Ok(Some(f)) if f.name() == Some("chart") => {
                    found = Some(app.store_body(repo.store(), f.into_body(), MAX_CHART).await);
                    break;
                }
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(e) => return error(StatusCode::BAD_REQUEST, e.to_string()),
            }
        }
        match found {
            Some(x) => x,
            None => {
                return error(
                    StatusCode::BAD_REQUEST,
                    "no chart in the form (field \"chart\")",
                );
            }
        }
    } else {
        app.store_body(repo.store(), req.into_body(), MAX_CHART)
            .await
    };
    let (sha256, size) = match stored {
        Ok(x) => x,
        Err(e) => return error(e.status(), e.to_string()),
    };
    let up = Upload {
        sha256,
        size,
        filename: None,
    };
    // Into the repository the request found, not one made again under
    // its name since.
    let (app2, r, actor) = (app.clone(), repo.clone(), caller.name().to_string());
    let who = caller.clone();
    let res = pkgpod_proto::client::spawn_blocking(move || {
        let by = pkgpod_engine::Actor {
            name: &actor,
            reads: None,
            admin: who.admin(&r),
        };
        app2.engine()
            .upload(&r, &up, &json!({"replace": force}), by)
            // The same chart again changes nothing: no row.
            .inspect(|o| {
                if o.version.is_some() {
                    app2.audit_in(&actor, "upload", &r, &o.summary);
                }
            })
    })
    .await;
    match res {
        Ok(Ok(o)) if o.held.is_some() => pkgpod_proto::reply::held(&repo.name, &o).expect("held"),
        Ok(Ok(_)) => reply(StatusCode::CREATED, json!({"saved": true})),
        // In the engine's words: a version there already (push with
        // force), a replacement or a name the repository refuses, or its
        // checks' rejection.
        Ok(Err(pkgpod_engine::Error::Conflict(m))) => error(StatusCode::CONFLICT, m),
        Ok(Err(pkgpod_engine::Error::Deleted(m))) => error(StatusCode::NOT_FOUND, m),
        Ok(Err(pkgpod_engine::Error::Invalid(m))) => error(StatusCode::BAD_REQUEST, m),
        Ok(Err(e)) => engine_err(&**app, e),
        Err(_) => internal(),
    }
}

/// An error of the engine not answered by its kind: the server's own
/// failure (its store, its database) in words that name no path
/// ([`Host::failed`]), the client's refused (400) in its words.
fn engine_err(app: &dyn Host, e: pkgpod_engine::Error) -> Response {
    match app.failed(&e) {
        Some(f) => error(f.status(), f.to_string()),
        None => error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

/// A task that panicked (the server logged it).
fn internal() -> Response {
    let f = Failed::default();
    error(f.status(), f.to_string())
}
