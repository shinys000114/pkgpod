// SPDX-License-Identifier: AGPL-3.0-only

//! The hosted pub repository API (v2) of a Pub repository: package
//! documents (`api/packages/<package>`, archive URLs absolute), archives
//! (`packages/<package>/versions/<version>.tar.gz`), and publishing as
//! `dart pub publish` does it: `api/packages/versions/new` names the
//! upload URL, the archive is posted there, and the client is sent on to
//! a finalizing URL that says how it went. A label is a read-only
//! repository at `<repo>/@<label>/`. What it needs of the server it runs
//! in comes through pkgpod-proto's [`Host`]; the server hands requests
//! to [`handle`] once the rights their routes declare ([`route`]) let
//! them on, and words its refusals in the API's ([`Refusals`]).

use std::collections::BTreeMap;
use std::sync::Arc;

use http::{HeaderValue, Method, StatusCode, header};
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{RepoInfo, Upload, Version};
use pkgpod_proto::body::{Request, Response};
use pkgpod_proto::form::Form;
use pkgpod_proto::host::Host;
use pkgpod_proto::route::{Label, Route, unlabelled};
use pkgpod_proto::{Caller, Need, Refusal, Refuse, Refused, Role};
use serde_json::{Value, json};

const V2: &str = "application/vnd.pub.v2+json";

fn reply(st: StatusCode, v: Value) -> Response {
    let mut r = pkgpod_proto::reply::json(st, &v);
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(V2));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    r
}

fn error(st: StatusCode, m: impl Into<String>) -> Response {
    reply(
        st,
        json!({"error": {"code": st.as_str(), "message": m.into()}}),
    )
}

/// What a request declares to the server's rights gate, by its method
/// and its path (past a label, which every route takes): reads, but
/// publishing (its upload URL asked for, the archive posted), legacy:
/// its handler refuses an anonymous reader 403 by itself, and a caller
/// without a role as the gate would (R1, which the next change flips
/// to [`Need::WRITE`]).
pub fn route(method: &Method, rel: &[String]) -> Route {
    let r: Vec<&str> = unlabelled(rel).iter().map(String::as_str).collect();
    let need = match (method, r.as_slice()) {
        (&Method::GET, ["api", "packages", "versions", "new"])
        | (&Method::POST, ["api", "packages", "versions", "upload"]) => Need::OWN,
        _ => Need::READ,
    };
    Route::new(need).label(Label::Leading)
}

/// The API's words for the gate's refusals: its errors, a 401 with its
/// challenge, which tells dart how to give it a token.
pub struct Refusals;

impl Refuse for Refusals {
    fn challenge(&self, _repo: &RepoInfo) -> Option<&'static str> {
        Some("Bearer realm=\"pub\", message=\"use a pkgpod token: dart pub token add <url>\"")
    }

    fn refusal(&self, r: &Refused<'_>) -> Response {
        let st = pkgpod_proto::refuse::status(r.why);
        match r.why {
            Refusal::Unauthenticated => error(st, "authentication required"),
            Refusal::Hidden => error(st, "not found"),
            Refusal::Forbidden => error(st, format!("no write access to {}", r.repo.name)),
            Refusal::LabelReadOnly => error(st, "a labelled version is read-only"),
            Refusal::ReadThrough => pkgpod_proto::refuse::server(r),
        }
    }
}

/// The refusal `why` of a request of `a`, in the API's words, by its
/// handler (at its legacy routes).
fn refused(a: &Ask, why: Refusal) -> Response {
    pkgpod_proto::refuse::refuse(
        &Refusals,
        &Refused {
            why,
            repo: &a.repo,
            name: &a.repo.name,
        },
    )
}

pub struct Ask {
    pub repo: RepoInfo,
    pub version: Option<Version>,
    pub labelled: bool,
    pub rel: Vec<String>,
    pub base: String,
    pub caller: Caller,
    pub role: Option<Role>,
}

pub async fn handle(app: Arc<dyn Host>, a: Ask, req: Request) -> Response {
    // A caller without a role reaches here at the legacy publishing
    // routes only (R1): the gate refused them any other request first.
    if a.role.is_none() {
        return refused(
            &a,
            if a.caller.anonymous() {
                Refusal::Unauthenticated
            } else {
                Refusal::Hidden
            },
        );
    }
    let method = req.method().clone();
    let r: Vec<&str> = a.rel.iter().map(String::as_str).collect();
    // Publishing: an anonymous reader is refused 403 too (R1), but at
    // a label, where it is asked to log in first, as the rule asks.
    let writer = || -> Option<Response> {
        if a.labelled {
            let why = pkgpod_proto::gate::labelled_write(a.role, a.caller.anonymous());
            return Some(refused(&a, why));
        }
        (a.role < Some(Role::Write)).then(|| refused(&a, Refusal::Forbidden))
    };
    let base = a.base.clone();
    match (&method, r.as_slice()) {
        (&Method::GET, ["api", "packages", "versions", "new"]) => {
            if let Some(r) = writer() {
                return r;
            }
            reply(
                StatusCode::OK,
                json!({"url": format!("{base}api/packages/versions/upload"), "fields": {}}),
            )
        }
        (&Method::POST, ["api", "packages", "versions", "upload"]) => {
            if let Some(r) = writer() {
                return r;
            }
            upload(&app, &a, req).await
        }
        (&Method::GET, ["api", "packages", "versions", "finalize"]) => {
            let q = pkgpod_proto::query::params(req.uri().query().unwrap_or(""));
            if let Some(e) = q.get("error").and_then(Value::as_str) {
                return error(StatusCode::BAD_REQUEST, e);
            }
            let m = q
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Uploaded.");
            reply(StatusCode::OK, json!({"success": {"message": m}}))
        }
        (m, ["api", "packages", name]) if *m == Method::GET || *m == Method::HEAD => {
            let vs = versions(&app, &a, name).await;
            if vs.is_empty() {
                return error(StatusCode::NOT_FOUND, format!("package {name} not found"));
            }
            let docs: Vec<Value> = vs
                .iter()
                .map(|(v, sha, meta)| {
                    let url = format!("{base}packages/{name}/versions/{v}.tar.gz");
                    crate::version_doc(meta, sha, &url)
                })
                .collect();
            reply(StatusCode::OK, crate::package_doc(name, &docs))
        }
        (m, ["packages", name, "versions", file]) if *m == Method::GET || *m == Method::HEAD => {
            let Some(v) = &a.version else {
                return error(StatusCode::NOT_FOUND, "not found");
            };
            match app
                .engine()
                .objects()
                .resolve(&v.root, &format!("{name}/{file}"))
            {
                Ok(Some(Entry::Blob { sha256, .. })) => {
                    app.serve_counted(
                        &a.repo.name,
                        "",
                        a.repo.store().path(&sha256),
                        sha256,
                        file,
                        req,
                    )
                    .await
                }
                _ => error(StatusCode::NOT_FOUND, "not found"),
            }
        }
        _ => error(StatusCode::NOT_FOUND, "not found"),
    }
}

/// The versions of `name`: (version, sha256, metadata).
async fn versions(
    app: &Arc<dyn Host>,
    a: &Ask,
    name: &str,
) -> Vec<(String, pkgpod_base::Digest, Value)> {
    let Some(v) = a.version.clone() else {
        return Vec::new();
    };
    if crate::check_name(name).is_err() {
        return Vec::new();
    }
    let (app2, name) = (app.clone(), name.to_string());
    tokio::task::spawn_blocking(move || {
        let mut out: BTreeMap<String, (pkgpod_base::Digest, Value)> = BTreeMap::new();
        for (_, e) in app2
            .engine()
            .objects()
            .walk(&v.root, &name)
            .unwrap_or_default()
        {
            if let Entry::Blob { sha256, meta, .. } = e
                && let Some(ver) = meta.get("version").and_then(Value::as_str)
            {
                out.insert(ver.to_string(), (sha256, meta.clone()));
            }
        }
        out.into_iter().map(|(v, (d, m))| (v, d, m)).collect()
    })
    .await
    .unwrap_or_default()
}

async fn upload(app: &Arc<dyn Host>, a: &Ask, req: Request) -> Response {
    let mut m = match Form::of(req, pkgpod_proto::body::MAX_UPLOAD) {
        Ok(m) => m,
        Err(e) => return error(StatusCode::BAD_REQUEST, format!("not an upload: {e}")),
    };
    let field = loop {
        match m.next_field().await {
            Ok(Some(f)) if f.name() == Some("file") => break f,
            Ok(Some(_)) => continue,
            Ok(None) => return error(StatusCode::BAD_REQUEST, "no file in the upload"),
            Err(e) => return error(StatusCode::BAD_REQUEST, e.to_string()),
        }
    };
    let stored = app.store_body(a.repo.store(), field.into_body(), crate::MAX_ARCHIVE);
    let (sha256, size) = match stored.await {
        Ok(x) => x,
        Err(e) => return error(StatusCode::BAD_REQUEST, e),
    };
    let up = Upload {
        sha256,
        size,
        filename: None,
    };
    // Into the repository the request found, not one made again under
    // its name since.
    let (app2, r, actor) = (app.clone(), a.repo.clone(), a.caller.name().to_string());
    let res = tokio::task::spawn_blocking(move || {
        app2.engine()
            .upload(&r, &up, &json!({}), &actor)
            .inspect(|o| app2.audit(&actor, "publish", &r.name, &o.summary))
    })
    .await;
    // Errors too are told at the finalizing URL, where dart pub reads
    // them (as the repository spec has it).
    let (key, text) = match res {
        // dart pub says what pub.dev says.
        Ok(Ok(o)) => (
            "message",
            match o
                .summary
                .strip_prefix("added ")
                .and_then(|s| s.split_once(' '))
            {
                Some((n, v)) => format!("Successfully uploaded {n} version {v}."),
                None => o.summary,
            },
        ),
        Ok(Err(pkgpod_engine::Error::Conflict(m) | pkgpod_engine::Error::Invalid(m))) => {
            ("error", m)
        }
        // Not at the finalizing URL, an address of the repository now
        // of that name.
        Ok(Err(pkgpod_engine::Error::Deleted(m))) => return error(StatusCode::NOT_FOUND, m),
        Ok(Err(e)) => ("error", e.to_string()),
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let mut q = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            q.push(b as char);
        } else {
            q.push_str(&format!("%{b:02X}"));
        }
    }
    let mut r = pkgpod_proto::reply::status(StatusCode::NO_CONTENT);
    if let Ok(v) = HeaderValue::from_str(&format!(
        "{}api/packages/versions/finalize?{key}={q}",
        a.base
    )) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}
