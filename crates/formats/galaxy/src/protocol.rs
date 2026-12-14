// SPDX-License-Identifier: AGPL-3.0-only

//! Galaxy's API (v3) of a Galaxy repository, as ansible-galaxy uses it:
//! the API root, a collection, its versions and each version (download
//! URLs absolute), publishing (a multipart upload, its file part
//! base64-encoded, then an import task the client polls; the import is
//! done by the time the upload answers). A label is a read-only server
//! at `<repo>/@<label>/`.
//!
//! The server takes the label and finds the address the client reads
//! the repository at, refuses what the rights its routes declare
//! ([`route`]) do not let on, in the API's words ([`Refusals`]), and
//! hands the request here; what it needs of the server comes through
//! pkgpod-proto's [`Host`].

use std::sync::Arc;

use base64::Engine as _;
use futures_util::StreamExt;
use http::{Method, StatusCode};
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{RepoInfo, Upload, Version};
use pkgpod_proto::body::{self, Body, Request, Response};
use pkgpod_proto::form::{Field, Form};
use pkgpod_proto::host::Host;
use pkgpod_proto::route::{Label, Route, unlabelled};
use pkgpod_proto::{Caller, Need, Refusal, Refuse, Refused};
use serde_json::{Value, json};

fn reply(st: StatusCode, v: Value) -> Response {
    let mut r = pkgpod_proto::reply::json(st, &v);
    pkgpod_proto::cache::set(r.headers_mut(), pkgpod_proto::cache::Class::Answer, st);
    r
}

/// An error in the API's words: its code follows the status, as
/// Galaxy's (Django REST framework's) do; a server's failure is no
/// client's `invalid`.
fn error(st: StatusCode, m: impl Into<String>) -> Response {
    let code = match st.as_u16() {
        401 => "not_authenticated",
        403 => "permission_denied",
        404 => "not_found",
        405 => "method_not_allowed",
        s if s >= 500 => "server_error",
        _ => "invalid",
    };
    reply(
        st,
        json!({"errors": [{"status": st.as_str(), "code": code, "title": m.into()}]}),
    )
}

/// What a request declares to the server's rights gate, by its method
/// and its path (past a label, which every route takes): reads, but a
/// publish, which writes.
pub fn route(method: &Method, rel: &[String]) -> Route {
    let r: Vec<&str> = unlabelled(rel).iter().map(String::as_str).collect();
    let need = match (method, r.as_slice()) {
        (&Method::POST, ["api", "v3", "artifacts", "collections"]) => Need::WRITE,
        _ => Need::READ,
    };
    Route::new(need).label(Label::Leading)
}

/// The API's words for the gate's refusals: its errors, a 401 with its
/// Token challenge; a logged-in caller without a role is told the
/// server is not there as anything else not there is.
pub struct Refusals;

impl Refuse for Refusals {
    fn challenge(&self, _repo: &RepoInfo) -> Option<&'static str> {
        Some("Token realm=\"pkgpod\"")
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

    /// Lane c (P10e): its 507 as an error of the API's, whose detail
    /// and code ansible-galaxy shows (of the server's plain text, only
    /// the status's reason).
    fn quota(&self, _repo: &RepoInfo, said: &str, _address: &str) -> Option<Response> {
        let st = StatusCode::INSUFFICIENT_STORAGE;
        Some(reply(
            st,
            json!({"errors": [{
                "status": st.as_str(),
                "code": "quota_exceeded",
                "title": "Insufficient Storage",
                "detail": said,
            }]}),
        ))
    }
}

pub struct Ask {
    pub repo: RepoInfo,
    pub version: Option<Version>,
    pub rel: Vec<String>,
    pub base: String,
    pub caller: Caller,
}

/// The versions of `ns.name`: (version, sha256, size, metadata).
async fn versions(
    app: &Arc<dyn Host>,
    v: &Option<Version>,
    ns: &str,
    name: &str,
) -> Vec<(semver::Version, pkgpod_base::Digest, u64, Value)> {
    let Some(v) = v.clone() else {
        return Vec::new();
    };
    if crate::check_name("namespace", ns).is_err() || crate::check_name("name", name).is_err() {
        return Vec::new();
    }
    let (app2, prefix) = (app.clone(), format!("{ns}/{name}"));
    let mut out = pkgpod_proto::client::spawn_blocking(move || {
        app2.engine()
            .objects()
            .walk(&v.root, &prefix)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(_, e)| match e {
                Entry::Blob { sha256, size, meta } => {
                    let ver = meta["collection_info"]["version"].as_str()?.to_string();
                    Some((semver::Version::parse(&ver).ok()?, sha256, size, meta))
                }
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
    let r: Vec<&str> = a.rel.iter().map(String::as_str).collect();
    let base = a.base.clone();
    let api = format!("{base}api/v3/");
    let coll_url = |ns: &str, name: &str| format!("{api}collections/{ns}/{name}/");
    match (&method, r.as_slice()) {
        // The API's root, at the server's URL (ansible-galaxy asks it
        // first) and at api/: v3, relative to each.
        (m, []) if *m == Method::GET || *m == Method::HEAD => reply(
            StatusCode::OK,
            json!({"available_versions": {"v3": "api/v3/"}, "server_version": "pkgpod", "description": "pkgpod Galaxy"}),
        ),
        (m, ["api"]) if *m == Method::GET || *m == Method::HEAD => reply(
            StatusCode::OK,
            json!({"available_versions": {"v3": "v3/"}, "server_version": "pkgpod", "description": "pkgpod Galaxy"}),
        ),
        (m, ["api", "v3"]) if *m == Method::GET || *m == Method::HEAD => reply(
            StatusCode::OK,
            json!({"collections": format!("{api}collections/")}),
        ),
        (m, ["api", "v3", "collections", ns, name]) if *m == Method::GET || *m == Method::HEAD => {
            let vs = versions(&app, &a.version, ns, name).await;
            let Some((hv, ..)) = vs.last() else {
                return error(
                    StatusCode::NOT_FOUND,
                    format!("collection {ns}.{name} not found"),
                );
            };
            // Made with its first upload, updated with its last, in
            // whatever order of versions they came.
            let times = vs.iter().map(|x| x.3["time"].as_i64().unwrap_or(0));
            let (first, last) = (times.clone().min(), times.max());
            let t = |at: Option<i64>| crate::time(at.unwrap_or(0));
            reply(
                StatusCode::OK,
                json!({
                    "href": coll_url(ns, name),
                    "namespace": ns, "name": name, "deprecated": false,
                    "versions_url": format!("{}versions/", coll_url(ns, name)),
                    "highest_version": {"href": format!("{}versions/{hv}/", coll_url(ns, name)), "version": hv.to_string()},
                    "created_at": t(first), "updated_at": t(last),
                }),
            )
        }
        (m, ["api", "v3", "collections", ns, name, "versions"])
            if *m == Method::GET || *m == Method::HEAD =>
        {
            let vs = versions(&app, &a.version, ns, name).await;
            if vs.is_empty() {
                return error(
                    StatusCode::NOT_FOUND,
                    format!("collection {ns}.{name} not found"),
                );
            }
            let url = format!("{}versions/", coll_url(ns, name));
            let data: Vec<Value> = vs
                .iter()
                .rev()
                .map(|(v, _, _, m)| {
                    let t = crate::time(m["time"].as_i64().unwrap_or(0));
                    json!({"version": v.to_string(), "href": format!("{url}{v}/"), "created_at": t, "updated_at": t})
                })
                .collect();
            reply(
                StatusCode::OK,
                json!({
                    "meta": {"count": data.len()},
                    "links": {"first": url, "previous": null, "next": null, "last": url},
                    "data": data,
                }),
            )
        }
        (m, ["api", "v3", "collections", ns, name, "versions", ver])
            if *m == Method::GET || *m == Method::HEAD =>
        {
            let vs = versions(&app, &a.version, ns, name).await;
            let Some((v, sha, size, meta)) = vs.iter().find(|x| x.0.to_string() == *ver) else {
                return error(
                    StatusCode::NOT_FOUND,
                    format!("{ns}.{name} {ver} not found"),
                );
            };
            let file = crate::artifact_name(ns, name, &v.to_string());
            let info = &meta["collection_info"];
            let t = crate::time(meta["time"].as_i64().unwrap_or(0));
            reply(
                StatusCode::OK,
                json!({
                    "version": v.to_string(),
                    "href": format!("{}versions/{v}/", coll_url(ns, name)),
                    "namespace": {"name": ns},
                    "collection": {"name": name, "href": coll_url(ns, name)},
                    "download_url": format!("{base}download/{file}"),
                    "artifact": {"filename": file, "sha256": sha.hex(), "size": size},
                    "metadata": {
                        "dependencies": info.get("dependencies").cloned().unwrap_or(json!({})),
                        "description": info.get("description").cloned().unwrap_or(Value::Null),
                        "tags": info.get("tags").cloned().unwrap_or(json!([])),
                        "authors": info.get("authors").cloned().unwrap_or(json!([])),
                        "license": info.get("license").cloned().unwrap_or(json!([])),
                    },
                    "created_at": t, "updated_at": t,
                }),
            )
        }
        (m, ["download", file]) if *m == Method::GET || *m == Method::HEAD => {
            let Some(v) = &a.version else {
                return error(StatusCode::NOT_FOUND, "not found");
            };
            // <ns>-<name>-<version>.tar.gz: under <ns>/<name>/.
            let mut parts = file.splitn(3, '-');
            let (Some(ns), Some(name)) = (parts.next(), parts.next()) else {
                return error(StatusCode::NOT_FOUND, "not found");
            };
            match app
                .engine()
                .objects()
                .resolve(&v.root, &format!("{ns}/{name}/{file}"))
            {
                Ok(Some(Entry::Blob { sha256, .. })) => {
                    app.serve_counted(&a.repo, "", a.repo.store().path(&sha256), sha256, file, req)
                        .await
                }
                _ => error(StatusCode::NOT_FOUND, "not found"),
            }
        }
        (&Method::POST, ["api", "v3", "artifacts", "collections"]) => upload(&app, &a, req).await,
        (m, ["api", "v3", "imports", "collections", id])
            if *m == Method::GET || *m == Method::HEAD =>
        {
            // Imported when uploaded: done (failures were the upload's),
            // or held for review, which ends the import as ansible-galaxy
            // waits for it, with a warning saying so; once its held
            // change is rejected (`<sha>-<held id>`, the artifact's digits
            // those of the change's), failed, saying so. A task whose
            // artifact is none of these, nor in the repository, is not
            // known: 404, as Galaxy answers.
            let now = crate::time(pkgpod_base::now());
            let (sha, held) = match id.split_once('-') {
                Some((sha, n)) => (sha, n.parse::<i64>().ok()),
                None => (*id, None),
            };
            if let Some((t, said)) = held_import(&app, &a, sha).await {
                return reply(
                    StatusCode::OK,
                    json!({"id": id, "state": "held", "created_at": t, "started_at": t,
                           "finished_at": t, "error": null,
                           "messages": [{"level": "WARNING", "message": said, "time": t}]}),
                );
            }
            if let Some(why) = held_end(&app, &a, sha, held).await {
                return reply(
                    StatusCode::OK,
                    json!({"id": id, "state": "failed", "created_at": now,
                           "started_at": now, "finished_at": now, "messages": [],
                           "error": {"code": "rejected", "description": why}}),
                );
            }
            if !published(&app, &a, sha).await {
                return error(StatusCode::NOT_FOUND, "not found");
            }
            reply(
                StatusCode::OK,
                json!({"id": id, "state": "completed", "created_at": now,
                       "started_at": now, "finished_at": now, "messages": [],
                       "error": null}),
            )
        }
        _ => error(StatusCode::NOT_FOUND, "not found"),
    }
}

/// The import task `id` (an artifact's sha256, its first 16 hex digits)
/// where a change held for review in `a`'s repository brings that
/// artifact: when it was held, and what its uploader and the
/// repository's admins are told of it (others: that it is held).
async fn held_import(app: &Arc<dyn Host>, a: &Ask, id: &str) -> Option<(String, String)> {
    if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let (app, r, who, id) = (
        app.clone(),
        a.repo.clone(),
        a.caller.clone(),
        id.to_ascii_lowercase(),
    );
    pkgpod_proto::client::spawn_blocking(move || {
        let held = app.engine().held_changes(r.id).ok()?;
        let h = held.into_iter().find(|h| {
            h.changes.iter().any(|c| {
                matches!(&c.new, Some(Entry::Blob { sha256, .. }) if sha256.hex().starts_with(&id))
            })
        })?;
        let said = if who.admin(&r) || (!who.anonymous() && who.name() == h.actor) {
            let why = h.verdicts["message"].as_str().unwrap_or("");
            pkgpod_proto::reply::held_line(&r.name, h.id, why)
        } else {
            "held for review".to_string()
        };
        Some((crate::time(h.created), said))
    })
    .await
    .ok()
    .flatten()
}

/// Whether the artifact of import task `id` (its sha256's first 16 hex
/// digits) is in the version of `a`'s repository the request reads:
/// published by its upload, or by the release of the change it was
/// held with.
async fn published(app: &Arc<dyn Host>, a: &Ask, id: &str) -> bool {
    if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let Some(v) = a.version.clone() else {
        return false;
    };
    let (app, id) = (app.clone(), id.to_ascii_lowercase());
    pkgpod_proto::client::spawn_blocking(move || {
        let all = app.engine().objects().walk(&v.root, "").unwrap_or_default();
        all.iter()
            .any(|(_, e)| matches!(e, Entry::Blob { sha256, .. } if sha256.hex().starts_with(&id)))
    })
    .await
    .unwrap_or(false)
}

/// Where the registry's state keeps the artifact of held change `id`
/// (its sha256's first 16 hex digits), as its upload's task names it:
/// kept by the server with the change ([`pkgpod_proto::host::held_key`]).
fn held_key(id: i64) -> String {
    pkgpod_proto::host::held_key(id)
}

/// How held change `held` of `a`'s repository ended, where it was
/// rejected (or held past its time): in words for `a`'s caller
/// ([`Host::held_end`]). Only where `sha` (the task's) is the digits
/// of the artifact the change was held with: of another id, nothing is
/// told, as of a task that is not there.
async fn held_end(app: &Arc<dyn Host>, a: &Ask, sha: &str, held: Option<i64>) -> Option<String> {
    let held = held?;
    let (app, r, who) = (app.clone(), a.repo.clone(), a.caller.clone());
    let sha = sha.to_ascii_lowercase();
    pkgpod_proto::client::spawn_blocking(move || {
        let kept = app.kv(&r).get(&held_key(held))?;
        if kept != sha.as_bytes() {
            return None;
        }
        app.held_end(&r, held, &*who)
    })
    .await
    .ok()
    .flatten()
}

/// Base64 that comes in pieces, decoded four characters at a time:
/// white space is left out, and nothing may follow the padding.
#[derive(Default)]
struct Base64Pieces {
    /// The characters short of four.
    rest: Vec<u8>,
    padded: bool,
}

impl Base64Pieces {
    /// The bytes that `piece` completes.
    fn decode(&mut self, piece: &[u8]) -> Result<Vec<u8>, String> {
        self.rest
            .extend(piece.iter().filter(|c| !c.is_ascii_whitespace()));
        let whole = self.rest.len() / 4 * 4;
        if self.padded && whole > 0 {
            return Err("base64 after its padding".into());
        }
        let out = base64::engine::general_purpose::STANDARD
            .decode(&self.rest[..whole])
            .map_err(|e| e.to_string())?;
        self.padded |= self.rest[..whole].ends_with(b"=");
        self.rest.drain(..whole);
        Ok(out)
    }

    /// Whether what came ends where base64 can.
    fn finish(&self) -> Result<(), String> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err("the base64 is cut short".into())
        }
    }
}

/// The file part sent in base64, decoded as it comes (into the store).
fn base64_body(field: Field<'_>) -> Body {
    // Four bytes for three, and line breaks a few more.
    const MAX_SENT: u64 = crate::MAX_ARTIFACT / 2 * 3;
    let chunks = http_body_util::BodyExt::into_data_stream(field.into_body());
    let start = (chunks, Base64Pieces::default(), 0u64);
    let decoded = futures_util::stream::unfold(start, |(mut f, mut b64, mut sent)| async move {
        let out = match f.next().await.transpose() {
            Err(e) => Err(e.to_string()),
            Ok(None) => match b64.finish() {
                Ok(()) => return None,
                Err(e) => Err(format!("file: {e}")),
            },
            Ok(Some(chunk)) => {
                sent += chunk.len() as u64;
                if sent > MAX_SENT {
                    Err(pkgpod_proto::form::field_too_large("file", MAX_SENT))
                } else {
                    b64.decode(&chunk).map_err(|e| format!("file: {e}"))
                }
            }
        };
        Some((out, (f, b64, sent)))
    });
    body::from_stream(decoded)
}

async fn upload(app: &Arc<dyn Host>, a: &Ask, req: Request) -> Response {
    let mut m = match Form::of(req, body::MAX_UPLOAD) {
        Ok(m) => m,
        Err(e) => return error(StatusCode::BAD_REQUEST, format!("not an upload: {e}")),
    };
    let mut file = None;
    let mut sha_given = None;
    loop {
        match m.next_field().await {
            Ok(Some(f)) => {
                let b64 = f
                    .headers()
                    .get("content-transfer-encoding")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.eq_ignore_ascii_case("base64"));
                // Only the file and its sha256 are read; other fields are
                // passed over unread. The file goes to the store as it
                // comes, so it is never held whole.
                match f.name().unwrap_or("") {
                    "file" => {
                        let part = if b64 { base64_body(f) } else { f.into_body() };
                        let stored = app
                            .store_body(a.repo.store(), part, crate::MAX_ARTIFACT)
                            .await;
                        match stored {
                            Ok(x) => file = Some(x),
                            Err(e) => return error(e.status(), e.to_string()),
                        }
                    }
                    "sha256" => {
                        let bytes = match f.capped(128).await {
                            Ok(b) => b,
                            Err(e) => return error(StatusCode::BAD_REQUEST, e),
                        };
                        let bytes = if b64 {
                            let clean: Vec<u8> = bytes
                                .iter()
                                .copied()
                                .filter(|c| !c.is_ascii_whitespace())
                                .collect();
                            match base64::engine::general_purpose::STANDARD.decode(clean) {
                                Ok(b) => b,
                                Err(e) => {
                                    return error(StatusCode::BAD_REQUEST, format!("sha256: {e}"));
                                }
                            }
                        } else {
                            bytes
                        };
                        sha_given = Some(String::from_utf8_lossy(&bytes).trim().to_string());
                    }
                    _ => continue,
                }
            }
            Ok(None) => break,
            Err(e) => return error(StatusCode::BAD_REQUEST, e.to_string()),
        }
    }
    let Some((sha256, size)) = file else {
        return error(StatusCode::BAD_REQUEST, "no file in the upload");
    };
    // Hex in either case.
    if let Some(given) = sha_given
        && !given.is_empty()
        && !given.eq_ignore_ascii_case(&sha256.hex())
    {
        return error(
            StatusCode::BAD_REQUEST,
            "the file's sha256 is not the one given",
        );
    }
    let up = Upload {
        sha256,
        size,
        filename: None,
    };
    // Into the repository the request found, not one made again under
    // its name since.
    let (app2, r, actor) = (app.clone(), a.repo.clone(), a.caller.name().to_string());
    let who = a.caller.clone();
    let digits = sha256.hex()[..16].to_string();
    let res = pkgpod_proto::client::spawn_blocking(move || {
        let by = pkgpod_engine::Actor {
            name: &actor,
            reads: None,
            admin: who.admin(&r),
        };
        app2.engine()
            .upload(&r, &up, &json!({}), by)
            // The same artifact again changes nothing: no row.
            .inspect(|o| {
                if o.version.is_some() {
                    app2.audit_in(&actor, "publish", &r, &o.summary);
                }
                // Held: its task, which names the change with the
                // artifact's digits, tells how it ended (not where it
                // could not be kept: logged).
                if let Some(id) = o.held {
                    let _ = app2.kv(&r).put(&held_key(id), digits.as_bytes(), None);
                }
            })
    })
    .await;
    let task = format!(
        "{}api/v3/imports/collections/{}/",
        a.base,
        &sha256.hex()[..16]
    );
    match res {
        // Held for review: the import's answer, with why; its task
        // names the held change, to say once it is rejected.
        Ok(Ok(o)) if o.held.is_some() => {
            let task = format!(
                "{}api/v3/imports/collections/{}-{}/",
                a.base,
                &sha256.hex()[..16],
                o.held.unwrap_or_default()
            );
            let said = pkgpod_proto::reply::held_text(&a.repo.name, &o).unwrap_or_default();
            let mut r = reply(
                StatusCode::ACCEPTED,
                json!({"task": task, "held": o.held, "message": said}),
            );
            pkgpod_proto::reply::set_held(&mut r, &o);
            r
        }
        Ok(Ok(_)) => reply(StatusCode::ACCEPTED, json!({ "task": task })),
        Ok(Err(pkgpod_engine::Error::Conflict(m) | pkgpod_engine::Error::Invalid(m))) => {
            error(StatusCode::BAD_REQUEST, m)
        }
        Ok(Err(pkgpod_engine::Error::Deleted(m))) => error(StatusCode::NOT_FOUND, m),
        // The server's own failure is told in words that name no path.
        Ok(Err(e)) => match app.failed(&e) {
            Some(f) => error(f.status(), f.to_string()),
            None => error(StatusCode::BAD_REQUEST, e.to_string()),
        },
        Err(_) => {
            let f = pkgpod_proto::Failed::default();
            error(f.status(), f.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header;

    /// An error's code follows its status: a server's failure (500, 507)
    /// is not the client's `invalid`.
    #[tokio::test]
    async fn errors_codes_follow_the_status() {
        for (st, code) in [
            (400, "invalid"),
            (401, "not_authenticated"),
            (403, "permission_denied"),
            (404, "not_found"),
            (405, "method_not_allowed"),
            (500, "server_error"),
            (507, "server_error"),
        ] {
            let r = error(StatusCode::from_u16(st).unwrap(), "hello");
            assert_eq!(r.status().as_u16(), st);
            let b = body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
            let v: Value = serde_json::from_slice(&b).unwrap();
            assert_eq!(v["errors"][0]["code"], code, "{st}");
            assert_eq!(v["errors"][0]["status"], st.to_string(), "{st}");
        }
    }

    #[test]
    fn base64_in_pieces() {
        let data: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        let text = base64::engine::general_purpose::STANDARD.encode(&data);
        // With line breaks, as MIME has them.
        let sent: String = text
            .as_bytes()
            .chunks(76)
            .map(|l| format!("{}\r\n", std::str::from_utf8(l).unwrap()))
            .collect();
        // Cut in two anywhere, and in pieces of one to nine bytes.
        for at in 0..=sent.len() {
            let mut b = Base64Pieces::default();
            let mut got = b.decode(&sent.as_bytes()[..at]).unwrap();
            got.extend(b.decode(&sent.as_bytes()[at..]).unwrap());
            b.finish().unwrap();
            assert_eq!(got, data, "cut at {at}");
        }
        for n in 1..=9 {
            let mut b = Base64Pieces::default();
            let mut got = Vec::new();
            for piece in sent.as_bytes().chunks(n) {
                got.extend(b.decode(piece).unwrap());
            }
            b.finish().unwrap();
            assert_eq!(got, data, "pieces of {n}");
        }
        // Padded, then more; cut short; not base64.
        let mut b = Base64Pieces::default();
        assert_eq!(b.decode(b"QQ==").unwrap(), b"A");
        assert_eq!(b.decode(b" \n").unwrap(), b"");
        assert!(b.decode(b"QUJD").is_err());
        let mut b = Base64Pieces::default();
        assert_eq!(b.decode(b"QUJDRA").unwrap(), b"ABC");
        assert!(b.finish().is_err());
        assert!(Base64Pieces::default().decode(b"QU*D").is_err());
    }

    /// A file part in base64 decoded as its form is read, and refused in
    /// the words its upload is (after "reading the upload: ").
    #[tokio::test]
    async fn base64_body_decoded_or_refused() {
        let part = |data: &str, end: &str| {
            format!(
                "--b\r\nContent-Disposition: form-data; name=\"file\"\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\n{data}{end}"
            )
        };
        let closed = "\r\n--b--\r\n";
        for (sent, got) in [
            (part("QUJD\r\nRA==", closed), Ok("ABCD")),
            (
                part("QU*D", closed),
                Err("file: Invalid symbol 42, offset 2."),
            ),
            (part("QUJDRA", closed), Err("file: the base64 is cut short")),
            (part("QUJD", ""), Err(pkgpod_proto::form::UNREADABLE)),
        ] {
            let req = http::Request::post("/")
                .header(header::CONTENT_TYPE, "multipart/form-data; boundary=b")
                .body(body::full(sent.clone()))
                .unwrap();
            let mut form = Form::of(req, 1 << 20).unwrap();
            let f = form.next_field().await.unwrap().unwrap();
            let decoded = body::to_bytes(base64_body(f), 1 << 20).await;
            let decoded = decoded.as_deref().map_err(|e| e.to_string());
            assert_eq!(
                decoded,
                got.map(str::as_bytes).map_err(String::from),
                "{sent}"
            );
        }
    }
}
