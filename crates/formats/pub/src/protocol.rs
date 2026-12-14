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
use pkgpod_proto::{Caller, Failed, Need, Refusal, Refuse, Refused};
use serde_json::{Value, json};

const V2: &str = "application/vnd.pub.v2+json";

fn reply(st: StatusCode, v: Value) -> Response {
    let mut r = pkgpod_proto::reply::json(st, &v);
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(V2));
    pkgpod_proto::cache::set(h, pkgpod_proto::cache::Class::Answer, st);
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
/// publishing (its upload URL asked for, the archive posted), which
/// writes.
pub fn route(method: &Method, rel: &[String]) -> Route {
    let r: Vec<&str> = unlabelled(rel).iter().map(String::as_str).collect();
    let need = match (method, r.as_slice()) {
        (&Method::GET, ["api", "packages", "versions", "new"])
        | (&Method::POST, ["api", "packages", "versions", "upload"]) => Need::WRITE,
        _ => Need::READ,
    };
    Route::new(need).label(Label::Leading)
}

/// pub's challenge: dart answers a 401 with it by showing its message.
const CHALLENGE: &str = "Bearer realm=\"pub\"";

/// The API's words for the gate's refusals: its errors, a 401 with its
/// challenge, whose message tells which URL to give dart a token for.
pub struct Refusals;

impl Refuse for Refusals {
    /// Without the address the request reached: no message.
    fn challenge(&self, _repo: &RepoInfo) -> Option<&'static str> {
        Some(CHALLENGE)
    }

    /// The message names the repository's address, as `dart pub token
    /// add` takes it; none where the address cannot be said in a quoted
    /// string.
    fn challenge_at(&self, _repo: &RepoInfo, address: &str) -> Option<HeaderValue> {
        if address.contains(['"', '\\']) {
            return None;
        }
        HeaderValue::from_str(&format!(
            "{CHALLENGE}, message=\"use a pkgpod token: dart pub token add {address}\""
        ))
        .ok()
    }

    fn refusal(&self, r: &Refused<'_>) -> Response {
        let st = pkgpod_proto::refuse::status(r.why);
        match r.why {
            Refusal::Unauthenticated => error(st, "authentication required"),
            Refusal::Forbidden => error(st, format!("no write access to {}", r.repo.name)),
            Refusal::LabelReadOnly => error(st, "a labelled version is read-only"),
            Refusal::Hidden | Refusal::ReadThrough => pkgpod_proto::refuse::server(r),
        }
    }

    /// Lane c (P10e): told at the finalizing URL, as the upload's other
    /// errors are, where dart pub shows it once (of a 507 to the upload
    /// it shows only that the upload failed, after asking seven times).
    fn quota(&self, _repo: &RepoInfo, said: &str, address: &str) -> Option<Response> {
        Some(finalize_at(address, "error", said))
    }
}

/// The upload's answer: 204 to the finalizing URL under `base` (the
/// repository's address as the client reached it), with `text` as its
/// `key` (`message`, `error`), where dart pub reads it.
fn finalize_at(base: &str, key: &str, text: &str) -> Response {
    let mut q = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            q.push(b as char);
        } else {
            q.push_str(&format!("%{b:02X}"));
        }
    }
    let mut r = pkgpod_proto::reply::status(StatusCode::NO_CONTENT);
    if let Ok(v) = HeaderValue::from_str(&format!("{base}api/packages/versions/finalize?{key}={q}"))
    {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}

pub struct Ask {
    pub repo: RepoInfo,
    pub version: Option<Version>,
    pub rel: Vec<String>,
    pub base: String,
    pub caller: Caller,
}

pub async fn handle(app: Arc<dyn Host>, a: Ask, req: Request) -> Response {
    let method = req.method().clone();
    let r: Vec<&str> = a.rel.iter().map(String::as_str).collect();
    let base = a.base.clone();
    match (&method, r.as_slice()) {
        (&Method::GET, ["api", "packages", "versions", "new"]) => reply(
            StatusCode::OK,
            json!({"url": format!("{base}api/packages/versions/upload"), "fields": {}}),
        ),
        (&Method::POST, ["api", "packages", "versions", "upload"]) => upload(&app, &a, req).await,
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
            let vs = match versions(&app, &a, name).await {
                Ok(vs) => vs,
                Err(f) => return error(f.status(), f.to_string()),
            };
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
            // Made for each request: revalidated by a strong ETag of
            // its bytes.
            let doc = crate::package_doc(name, &docs).to_string();
            pkgpod_proto::reply::document(req.headers(), method == Method::HEAD, V2, doc)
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
                    app.serve_counted(&a.repo, "", a.repo.store().path(&sha256), sha256, file, req)
                        .await
                }
                _ => error(StatusCode::NOT_FOUND, "not found"),
            }
        }
        _ => error(StatusCode::NOT_FOUND, "not found"),
    }
}

/// The versions of `name`: (version, sha256, metadata); none for a name
/// that is not a package's. A tree that cannot be read is an error, not
/// a package without versions, told in words that name no path.
async fn versions(
    app: &Arc<dyn Host>,
    a: &Ask,
    name: &str,
) -> Result<Vec<(String, pkgpod_base::Digest, Value)>, Failed> {
    let Some(v) = a.version.clone() else {
        return Ok(Vec::new());
    };
    if crate::check_name(name).is_err() {
        return Ok(Vec::new());
    }
    let (app2, name) = (app.clone(), name.to_string());
    pkgpod_proto::client::spawn_blocking(move || {
        let mut out: BTreeMap<String, (pkgpod_base::Digest, Value)> = BTreeMap::new();
        for (_, e) in app2
            .engine()
            .objects()
            .walk(&v.root, &name)
            .map_err(|e| app2.failed(&e).unwrap_or_default())?
        {
            if let Entry::Blob { sha256, meta, .. } = e
                && let Some(ver) = meta.get("version").and_then(Value::as_str)
            {
                out.insert(ver.to_string(), (sha256, meta.clone()));
            }
        }
        Ok(out.into_iter().map(|(v, (d, m))| (v, d, m)).collect())
    })
    .await
    .unwrap_or_else(|_| Err(Failed::default()))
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
        Err(e) => return error(e.status(), e.to_string()),
    };
    let up = Upload {
        sha256,
        size,
        filename: None,
    };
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
            .upload(&r, &up, &json!({}), by)
            // The same archive again changes nothing: no row.
            .inspect(|o| {
                if o.version.is_some() {
                    app2.audit_in(&actor, "publish", &r, &o.summary);
                }
            })
    })
    .await;
    // Held for review: the upload goes on as the protocol has it (204
    // to the finalizing URL), which tells why; its id in the header.
    let held = match &res {
        Ok(Ok(o)) => o.held.map(|_| o.clone()),
        _ => None,
    };
    // Errors too are told at the finalizing URL, where dart pub reads
    // them (as the repository spec has it).
    let (key, text) = match res {
        Ok(Ok(o)) if o.held.is_some() => (
            "message",
            pkgpod_proto::reply::held_text(&a.repo.name, &o).unwrap_or_default(),
        ),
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
        // The server's own failure, not at the finalizing URL (it would
        // say it as the client's), in words that name no path.
        Ok(Err(e)) => match app.failed(&e) {
            Some(f) => return error(f.status(), f.to_string()),
            None => ("error", e.to_string()),
        },
        Err(_) => {
            let f = Failed::default();
            return error(f.status(), f.to_string());
        }
    };
    let mut r = finalize_at(&a.base, key, &text);
    if let Some(o) = &held {
        pkgpod_proto::reply::set_held(&mut r, o);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo() -> RepoInfo {
        RepoInfo {
            id: 1,
            name: "dartpkgs".into(),
            format: "pub".into(),
            kind: pkgpod_engine::Kind::Hosted,
            storage: String::new(),
            storage_path: Default::default(),
            settings: json!({}),
            current: None,
            created: 0,
        }
    }

    /// The 401's message names the repository's address for `dart pub
    /// token add`; an address that cannot be said in a quoted string,
    /// none (the challenge without a message).
    #[test]
    fn rights_pub_s_challenge_names_the_repository_s_address() {
        let at = repo();
        assert_eq!(Refusals.challenge(&at), Some("Bearer realm=\"pub\""));
        assert_eq!(
            Refusals
                .challenge_at(&at, "http://127.0.0.1:8080/dartpkgs/")
                .unwrap(),
            "Bearer realm=\"pub\", message=\"use a pkgpod token: dart pub token add http://127.0.0.1:8080/dartpkgs/\""
        );
        for odd in [
            "http://a\"b/dartpkgs/",
            "http://a\\b/dartpkgs/",
            "http://a\nb/",
        ] {
            assert_eq!(Refusals.challenge_at(&at, odd), None, "{odd:?}");
        }
    }
}
