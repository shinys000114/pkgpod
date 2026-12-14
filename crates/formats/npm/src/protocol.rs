// SPDX-License-Identifier: AGPL-3.0-only

//! The npm registry endpoints of an npm repository: packuments made per
//! request (tarball URLs absolute, from the address asked), tarballs,
//! `npm publish`, the dist-tag API, ping and whoami.
//!
//! Every request of a hosted npm repository comes here; a leading `@`
//! is always a scope, so labelled versions are at
//! `<repo>/-/label/<label>/`. What it needs of the server it runs in
//! comes through [`Host`]; the server hands requests to [`handle`] once
//! the rights their routes declare ([`route`]) let them on, and words
//! its refusals in the registry's ([`Refusals`]).

use std::sync::Arc;

use crate::{Packages, VersionMeta, tag_path, tarball_name, version_path};
use http::{HeaderValue, Method, StatusCode, header};
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{Kind, RepoInfo, Version};
use pkgpod_proto::body::{self, Request, Response};
use pkgpod_proto::route::Route;
use serde_json::{Value, json};

use pkgpod_proto::host::Writer;
use pkgpod_proto::{Caller, Need, Refusal, Refuse, Refused};

fn reply(st: StatusCode, v: Value) -> Response {
    let mut r = pkgpod_proto::reply::json(st, &v);
    pkgpod_proto::cache::set(r.headers_mut(), pkgpod_proto::cache::Class::Answer, st);
    r
}

/// The registry's 404, in the JSON npm reads a registry's error from:
/// what a name, version or endpoint it does not have answers, at a
/// group or a proxy too, and a write to their own endpoints under `-/`.
pub fn not_found() -> Response {
    reply(StatusCode::NOT_FOUND, json!({"error": "Not found"}))
}

/// The registry's error of status `st`: `{"error": msg}`, the JSON npm
/// reads a registry's error from and prints after the status (of a body
/// that is not, it prints none), not to be cached. A group or a proxy
/// says its own refusals in it too.
pub fn err(st: StatusCode, msg: impl Into<String>) -> Response {
    reply(st, json!({"error": msg.into()}))
}

/// The registry's 401 to a caller it needs to know, with its challenge.
pub fn unauthorized() -> Response {
    let mut r = err(StatusCode::UNAUTHORIZED, "authentication required");
    r.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"pkgpod\""),
    );
    r
}

/// npm's words for the rights gate's refusals: the hosted registry's
/// errors, `{"error": ...}`, which npm prints after the status as the
/// registry's reason, at its groups and proxies too, where a write's
/// 405 says the server's words in them (and what they allow). Its
/// challenge is its own Bearer, but at a group or a proxy the server's
/// (R5).
pub struct Refusals;

impl Refuse for Refusals {
    fn challenge(&self, repo: &RepoInfo) -> Option<&'static str> {
        Some(if matches!(repo.kind, Kind::Proxy | Kind::Group) {
            pkgpod_proto::refuse::BASIC
        } else {
            "Bearer realm=\"pkgpod\""
        })
    }

    fn refusal(&self, r: &Refused<'_>) -> Response {
        match r.why {
            Refusal::Unauthenticated => unauthorized(),
            Refusal::Hidden => pkgpod_proto::refuse::server(r),
            Refusal::Forbidden => err(
                StatusCode::FORBIDDEN,
                format!("no write access to {}", r.repo.name),
            ),
            Refusal::ReadThrough | Refusal::LabelReadOnly => {
                match pkgpod_proto::refuse::read_through(r) {
                    Some(words) => {
                        let mut res = err(StatusCode::METHOD_NOT_ALLOWED, words);
                        pkgpod_proto::refuse::allow_reads(&mut res);
                        res
                    }
                    None => err(
                        StatusCode::METHOD_NOT_ALLOWED,
                        format!("{} is read only", r.repo.name),
                    ),
                }
            }
        }
    }
}

/// The package name at the start of `rel` and what follows it.
fn split_name(rel: &[String]) -> Option<(String, &[String])> {
    let first = rel.first()?;
    if first.starts_with('@') {
        let second = rel.get(1)?;
        Some((format!("{first}/{second}"), &rel[2..]))
    } else {
        Some((first.clone(), &rel[1..]))
    }
}

/// What a request declares to the server's rights gate, by its method
/// and path, as [`handle`] matches them: a change (a publish, an
/// unpublish or a deprecation at a revision, a tarball's removal, a
/// dist-tag set or removed) writes, who am I needs a login, the rest
/// reads (what is not offered is not found, to a reader too, `npm
/// audit`'s POSTs among them: [`query`]). A revision that is not the
/// package's is told only to one who may write. What is changed at a
/// revision (`npm unpublish`'s packument put back without a version,
/// whose attachments are not read, the package or a tarball deleted)
/// adds no bytes: it goes on while the disk is too full for a publish.
/// A leading `@` is a scope, not a label: labels are under `-/label/`,
/// which the handler reads.
pub fn route(method: &Method, rel: &[String]) -> Route {
    let need = if rel.first().map(String::as_str) == Some("-") {
        match (&rel[1..], method) {
            ([w], _) if w == "whoami" => Need::READ.logged_in(),
            ([p, rest @ ..], m) if p == "package" => match split_name(rest) {
                Some((_, [d, _]))
                    if d == "dist-tags" && (*m == Method::PUT || *m == Method::DELETE) =>
                {
                    Need::WRITE
                }
                _ => Need::READ,
            },
            _ => Need::READ,
        }
    } else if *method == Method::GET || *method == Method::HEAD {
        Need::READ
    } else {
        match split_name(rel) {
            None => Need::READ,
            Some((_, rest)) => {
                let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
                match (method, rest.as_slice()) {
                    (&Method::PUT, []) => Need::WRITE,
                    (&Method::PUT | &Method::DELETE, ["-rev", _])
                    | (&Method::DELETE, ["-", _, "-rev", _]) => {
                        return Route::new(Need::WRITE).adds_no_bytes();
                    }
                    _ => Need::READ,
                }
            }
        }
    };
    Route::new(need)
}

/// Whether `method` at `rel` is `npm audit`'s, which `npm install`
/// sends unless told not to: a POST of
/// `-/npm/v1/security/advisories/bulk` or of
/// `-/npm/v1/security/audits/quick`, which asks, not writes. The
/// registry does not offer it (404, which npm goes on after), to every
/// caller who may read: at a group or a proxy too, where it is the
/// registry's as here, a read, not a write their serving refuses.
pub fn query(method: &Method, rel: &[String]) -> bool {
    *method == Method::POST
        && (rel == ["-", "npm", "v1", "security", "advisories", "bulk"]
            || rel == ["-", "npm", "v1", "security", "audits", "quick"])
}

/// What npm's registry asks of the server it runs in, besides what
/// every format does.
pub trait Host: pkgpod_proto::host::Host {
    /// The version `label` names in `repo`, if it is there.
    fn labelled(&self, repo: &str, label: &str) -> Option<Version>;
}

pub struct Ask {
    pub repo: RepoInfo,
    pub current: Option<Version>,
    pub rel: Vec<String>,
    /// The repository's URL as the request reached it, ending in `/`.
    pub base: String,
    pub caller: Caller,
    /// What the request writes through.
    pub writer: Writer,
}

pub async fn handle(app: Arc<dyn Host>, a: Ask, req: Request) -> Response {
    let method = req.method().clone();
    let reading = method == Method::GET || method == Method::HEAD;
    let rel = a.rel.as_slice();
    // The registry's own endpoints.
    if rel.first().map(String::as_str) == Some("-") {
        // `npm audit`'s, not offered: its body is the server's to read
        // off, as any refused one's is, within its limits of size and
        // time (a client sending it slowly holds the connection no
        // longer).
        if query(&method, rel) {
            return not_found();
        }
        return match (&rel[1..], &method) {
            ([p], _) if p == "ping" => reply(StatusCode::OK, json!({})),
            ([w], _) if w == "whoami" => {
                // The caller's own: kept by no cache.
                let mut r = reply(StatusCode::OK, json!({"username": a.caller.name()}));
                pkgpod_proto::cache::set(
                    r.headers_mut(),
                    pkgpod_proto::cache::Class::Personal,
                    StatusCode::OK,
                );
                r
            }
            ([l, label, rest @ ..], m)
                if l == "label" && (*m == Method::GET || *m == Method::HEAD) =>
            {
                let Some(v) = app.labelled(&a.repo.name, label) else {
                    return not_found();
                };
                let base = format!("{}-/label/{label}/", a.base);
                read(&app, &a.repo, Some(v), rest, &base, req).await
            }
            ([p, rest @ ..], _) if p == "package" => dist_tags(&app, &a, rest, req).await,
            ([v1, s], m)
                if v1 == "v1" && s == "search" && (*m == Method::GET || *m == Method::HEAD) =>
            {
                search(&app, &a, req.uri().query().unwrap_or("")).await
            }
            _ => not_found(),
        };
    }
    if reading {
        return read(&app, &a.repo, a.current.clone(), rel, &a.base, req).await;
    }
    // npm publish (a version attached), npm deprecate (the packument
    // put back changed), npm unpublish (the packument put back without
    // the version at /-rev/<rev>, then its tarball or the whole package
    // deleted).
    if let Some((name, rest)) = split_name(rel) {
        let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
        let change = match (&method, rest.as_slice()) {
            (&Method::PUT, []) => Some(Change::Put { unpublish: false }),
            (&Method::PUT, ["-rev", r]) | (&Method::DELETE, ["-rev", r]) => {
                // What the client read must still be what is here: else it
                // would undo another's publish. Only one who may write
                // gets this far (the gate refused any other first). The
                // package's tree is read off the async threads.
                let here = match a.current.clone() {
                    Some(v) => {
                        let (app2, name2) = (app.clone(), name.clone());
                        match pkgpod_proto::client::spawn_blocking(move || {
                            crate::rev(&name2, &packages(&*app2, &v, &name2))
                        })
                        .await
                        {
                            Ok(here) => Some(here),
                            Err(_) => return internal(),
                        }
                    }
                    None => None,
                };
                if here.as_deref() != Some(*r) {
                    return err(
                        StatusCode::CONFLICT,
                        format!("{name} changed since it was read (revision {r}): read it again"),
                    );
                }
                Some(if method == Method::PUT {
                    Change::Put { unpublish: true }
                } else {
                    Change::DeleteAll
                })
            }
            (&Method::DELETE, ["-", file, "-rev", _]) => {
                Some(Change::DeleteTarball(file.to_string()))
            }
            _ => None,
        };
        if let Some(change) = change {
            return match change {
                Change::Put { unpublish } => {
                    let body = match body::to_bytes(req.into_body(), crate::MAX_PUBLISH).await {
                        Ok(b) => b,
                        Err(_) => {
                            return err(
                                StatusCode::PAYLOAD_TOO_LARGE,
                                format!("a publish is at most {} MiB", crate::MAX_PUBLISH >> 20),
                            );
                        }
                    };
                    // Whether a version is attached, read off the async
                    // threads: the document for update, none for a publish
                    // (which parses the body again itself).
                    let b2 = body.clone();
                    let doc = pkgpod_proto::client::spawn_blocking(move || {
                        let doc: Value = serde_json::from_slice(&b2).unwrap_or(Value::Null);
                        let attached = !unpublish
                            && doc
                                .get("_attachments")
                                .is_some_and(|x| x.as_object().is_some_and(|o| !o.is_empty()));
                        (!attached).then_some(doc)
                    })
                    .await;
                    match doc {
                        Ok(None) => publish(&app, &a, &name, body).await,
                        Ok(Some(doc)) => update(&app, &a, &name, doc, unpublish).await,
                        Err(_) => internal(),
                    }
                }
                Change::DeleteAll => remove(&app, &a, &name, None).await,
                Change::DeleteTarball(file) => {
                    let short = name.rsplit('/').next().unwrap_or(&name).to_string();
                    match file
                        .strip_prefix(&format!("{short}-"))
                        .and_then(|x| x.strip_suffix(".tgz"))
                    {
                        Some(v) => remove(&app, &a, &name, Some(v.to_string())).await,
                        None => not_found(),
                    }
                }
            };
        }
    }
    // Endpoints not offered (audit, login): npm goes on without.
    not_found()
}

/// The packages of the version (one package's subtree only).
fn packages(app: &dyn Host, v: &Version, pkg: &str) -> Packages {
    let leaves = app
        .engine()
        .objects()
        .walk(&v.root, pkg)
        .unwrap_or_default();
    Packages::of(&leaves)
}

async fn read(
    app: &Arc<dyn Host>,
    r: &RepoInfo,
    v: Option<Version>,
    rel: &[String],
    base: &str,
    req: Request,
) -> Response {
    let Some(v) = v else {
        return not_found();
    };
    let Some((name, rest)) = split_name(rel) else {
        return not_found();
    };
    if crate::check_name(&name).is_err() {
        return not_found();
    }
    match rest {
        [] => {
            let (app2, name2, base2, r2) = (app.clone(), name.clone(), base.to_string(), r.clone());
            let doc = pkgpod_proto::client::spawn_blocking(move || {
                let hidden = app2.hidden(&r2);
                let p = packages(&*app2, &v, &name2);
                crate::packument(&name2, &p, &base2, hidden.versions(&name2))
            })
            .await
            .ok()
            .flatten();
            let Some(doc) = doc else {
                return not_found();
            };
            // Revalidated by its ETag, as every document made per
            // request is (a 304 keeps the ETag and Cache-Control).
            pkgpod_proto::reply::document(
                req.headers(),
                req.method() == Method::HEAD,
                "application/json",
                serde_json::to_vec(&doc).expect("json"),
            )
        }
        [dash, file] if dash == "-" => {
            let short = name.rsplit('/').next().unwrap_or(&name);
            let Some(ver) = file
                .strip_prefix(&format!("{short}-"))
                .and_then(|x| x.strip_suffix(".tgz"))
            else {
                return not_found();
            };
            if tarball_name(&name, ver) != *file {
                return not_found();
            }
            let entry = app
                .engine()
                .objects()
                .resolve(&v.root, &version_path(&name, ver));
            let Ok(Some(Entry::Blob { sha256, .. })) = entry else {
                return not_found();
            };
            app.serve_counted(r, "", r.store().path(&sha256), sha256, file, req)
                .await
        }
        _ => not_found(),
    }
}

/// npm search: packages whose name, description or keywords hold every
/// word asked, each with its latest version, as its packument says it
/// ([`latest_left`]): the versions hidden or quarantined left out, and
/// a package with none left.
async fn search(app: &Arc<dyn Host>, a: &Ask, query: &str) -> Response {
    let q = pkgpod_proto::query::params(query);
    let s = |k: &str| q.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let words: Vec<String> = s("text")
        .to_lowercase()
        .split_whitespace()
        .map(String::from)
        .collect();
    let size: usize = s("size").parse().unwrap_or(20).clamp(1, 250);
    let from: usize = s("from").parse().unwrap_or(0);
    let Some(v) = a.current.clone() else {
        return reply(StatusCode::OK, json!({"objects": [], "total": 0}));
    };
    let (app2, r2) = (app.clone(), a.repo.clone());
    let found = pkgpod_proto::client::spawn_blocking(move || {
        let leaves = app2.engine().objects().walk(&v.root, "").unwrap_or_default();
        let p = Packages::of(&leaves);
        let hidden = app2.hidden(&r2);
        let mut out = Vec::new();
        for (name, versions) in &p.versions {
            let tagged = p.tags.get(name).and_then(|t| t.get("latest"));
            let left = versions.keys().filter(|v| !hidden.versions(name).contains(*v));
            let latest = latest_left(tagged.map(String::as_str), left).and_then(|l| versions.get(l));
            let Some((m, _, _)) = latest else {
                continue;
            };
            let man = &m.manifest;
            let hay = format!(
                "{name} {} {}",
                man.get("description").and_then(Value::as_str).unwrap_or(""),
                man.get("keywords").map(|k| k.to_string()).unwrap_or_default()
            )
            .to_lowercase();
            if !words.iter().all(|w| hay.contains(w.as_str())) {
                continue;
            }
            out.push(json!({
                "package": {
                    "name": name,
                    "version": man.get("version").cloned().unwrap_or(Value::Null),
                    "description": man.get("description").cloned().unwrap_or(Value::Null),
                    "keywords": man.get("keywords").cloned().unwrap_or(json!([])),
                    "date": crate::iso_time(m.time),
                    "links": {},
                    "publisher": {"username": ""},
                    "maintainers": [],
                },
                "score": {"final": 1.0, "detail": {"quality": 1.0, "popularity": 1.0, "maintenance": 1.0}},
                "searchScore": 1.0,
            }));
        }
        out
    })
    .await
    .unwrap_or_default();
    let total = found.len();
    let objects: Vec<Value> = found.into_iter().skip(from).take(size).collect();
    reply(
        StatusCode::OK,
        json!({"objects": objects, "total": total, "time": crate::iso_time(pkgpod_base::now())}),
    )
}

/// The latest of versions `left` (those not hidden or quarantined), as
/// a packument's `latest` is ([`crate::rules::leave_out`]): the one the
/// `latest` tag names (`tagged`) where it is left, else the highest
/// release left, else the highest version left; none where none is.
fn latest_left<'a>(
    tagged: Option<&str>,
    left: impl Iterator<Item = &'a String>,
) -> Option<&'a str> {
    let left: Vec<&str> = left.map(String::as_str).collect();
    if let Some(t) = tagged.and_then(|t| left.iter().find(|v| **v == t)) {
        return Some(t);
    }
    let highest = |release: bool| {
        left.iter()
            .filter(|x| !release || !pkgpod_engine::version::semver_pre(x))
            .max_by(|a, b| crate::compare(a, b))
            .copied()
    };
    highest(true).or_else(|| highest(false))
}

enum Change {
    Put { unpublish: bool },
    DeleteAll,
    DeleteTarball(String),
}

/// A packument put back: each version's deprecation as it says; with
/// `unpublish`, the versions it no longer has are removed.
async fn update(app: &Arc<dyn Host>, a: &Ask, name: &str, doc: Value, unpublish: bool) -> Response {
    let Some(sent) = doc.get("versions").and_then(Value::as_object).cloned() else {
        return err(StatusCode::BAD_REQUEST, "no versions in the document");
    };
    let Some(cur) = a.current.clone() else {
        return not_found();
    };
    let (app2, w, name2) = (app.clone(), a.writer.clone(), name.to_string());
    let res = pkgpod_proto::client::spawn_blocking(move || {
        let have = packages(&*app2, &cur, &name2);
        let Some(versions) = have.versions.get(&name2) else {
            return Err(pkgpod_engine::Error::NotFound(format!("no {name2}")));
        };
        let mut ops: Vec<(&str, Value)> = Vec::new();
        for (v, (m, _, _)) in versions {
            match sent.get(v) {
                Some(s) => {
                    let want = s.get("deprecated").and_then(Value::as_str).unwrap_or("");
                    let now = m
                        .manifest
                        .get("deprecated")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if want != now {
                        ops.push((
                            "deprecate",
                            json!({"package": name2, "version": v, "message": want}),
                        ));
                    }
                }
                None if unpublish => {
                    ops.push(("unpublish", json!({"package": name2, "version": v})))
                }
                None => {}
            }
        }
        if ops.is_empty() {
            return Ok(None);
        }
        let f = app2.engine().format("npm")?.clone();
        let out = w.change(
            "npm",
            Box::new(|cx, e| {
                let mut said = Vec::new();
                for (op, p) in &ops {
                    said.push(f.op(cx, op, p, e)?);
                }
                Ok(said.join("; "))
            }),
        )?;
        Ok(Some(out.summary))
    })
    .await;
    match res {
        Ok(Ok(s)) => reply(StatusCode::OK, json!({"ok": true, "summary": s})),
        Ok(Err(pkgpod_engine::Error::NotFound(m) | pkgpod_engine::Error::Deleted(m))) => {
            err(StatusCode::NOT_FOUND, m)
        }
        Ok(Err(e)) => engine_err(&**app, e),
        Err(_) => internal(),
    }
}

/// Unpublishes a version (`Some`) or the whole package; a version
/// already gone is fine (npm deletes its tarball after putting the
/// packument back without it).
async fn remove(app: &Arc<dyn Host>, a: &Ask, name: &str, version: Option<String>) -> Response {
    let (app2, w, name2) = (app.clone(), a.writer.clone(), name.to_string());
    let res = pkgpod_proto::client::spawn_blocking(move || {
        let f = app2.engine().format("npm")?.clone();
        let p = json!({"package": name2, "version": version.clone().unwrap_or_default()});
        match w.change("unpublish", Box::new(|cx, e| f.op(cx, "unpublish", &p, e))) {
            Ok(_) => Ok(()),
            Err(pkgpod_engine::Error::NotFound(_)) if version.is_some() => Ok(()),
            Err(e) => Err(e),
        }
    })
    .await;
    match res {
        Ok(Ok(())) => reply(StatusCode::OK, json!({"ok": true})),
        Ok(Err(pkgpod_engine::Error::NotFound(m) | pkgpod_engine::Error::Deleted(m))) => {
            err(StatusCode::NOT_FOUND, m)
        }
        Ok(Err(e)) => engine_err(&**app, e),
        Err(_) => internal(),
    }
}

async fn publish(app: &Arc<dyn Host>, a: &Ask, name: &str, body: bytes::Bytes) -> Response {
    let (app2, w, name2) = (app.clone(), a.writer.clone(), name.to_string());
    let repo = a.writer.repo().name.clone();
    let res = pkgpod_proto::client::spawn_blocking(
        move || -> Result<pkgpod_engine::Outcome, (StatusCode, String)> {
            let p = crate::parse_publish(&name2, &body)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            drop(body);
            let (sha, size) = w.repo().store().put_bytes(&p.tarball).map_err(|e| {
                let e = app2.store_failed(&e);
                (e.status(), e.to_string())
            })?;
            let meta = VersionMeta {
                manifest: p.manifest.clone(),
                shasum: p.shasum.clone(),
                integrity: p.integrity.clone(),
                time: pkgpod_base::now(),
            };
            // Into the repository the request found, not one made again
            // under its name since.
            let edit = |_: &pkgpod_engine::Cx, e: &mut pkgpod_engine::Edit| {
                let at = version_path(&p.name, &p.version);
                if e.get(&at)?.is_some() {
                    return Err(pkgpod_engine::Error::Conflict(format!(
                        "cannot publish over the previously published version {}@{}",
                        p.name, p.version
                    )));
                }
                e.put(&at, Entry::blob(sha, size, meta.to_json()))?;
                let mut tags = p.tags.clone();
                for t in &tags {
                    e.put(&tag_path(&p.name, t), Entry::Ref { target: at.clone() })?;
                }
                // The first version is latest whatever it was tagged: put
                // where none is, so of two first publishes checked at
                // once, a later one tagged beta leaves the latest the
                // other set meanwhile.
                if !tags.iter().any(|t| t == "latest")
                    && e.put_if_none(
                        &tag_path(&p.name, "latest"),
                        Entry::Ref { target: at.clone() },
                    )?
                {
                    tags.push("latest".into());
                }
                Ok(format!(
                    "publish {}@{} ({})",
                    p.name,
                    p.version,
                    tags.join(", ")
                ))
            };
            match w.change("publish", Box::new(edit)) {
                Ok(o) => Ok(o),
                // A version there already, a name taken (protect_names,
                // publish_rules, a group's), the repository's checks'
                // rejection: forbidden, as npm's registry answers, which
                // npm prints with its reason. Not a 409: npm takes that
                // for a race, reads the packument again and puts it once
                // more, so the checks run twice, and a new package's
                // read answers 404, which npm prints instead.
                Err(pkgpod_engine::Error::Conflict(m)) => Err((StatusCode::FORBIDDEN, m)),
                Err(pkgpod_engine::Error::Deleted(m)) => Err((StatusCode::NOT_FOUND, m)),
                Err(e) => Err(match app2.failed(&e) {
                    Some(f) => (f.status(), f.to_string()),
                    None => (StatusCode::BAD_REQUEST, e.to_string()),
                }),
            }
        },
    )
    .await;
    match res {
        // Held for review: accepted, npm's shape, with why.
        Ok(Ok(o)) if o.held.is_some() => {
            let said = pkgpod_proto::reply::held_text(&repo, &o).unwrap_or_default();
            let mut r = reply(
                StatusCode::ACCEPTED,
                json!({"ok": true, "id": name, "summary": o.summary, "held": o.held, "message": said}),
            );
            pkgpod_proto::reply::set_held(&mut r, &o);
            r
        }
        Ok(Ok(o)) => reply(
            StatusCode::CREATED,
            json!({"ok": true, "id": name, "summary": o.summary}),
        ),
        Ok(Err((st, m))) => err(st, m),
        Err(_) => internal(),
    }
}

/// An error of the engine not answered by its kind: the server's own
/// failure (its store, its database) in words that name no path
/// ([`Host::failed`]), the client's refused (400) in its words.
fn engine_err(app: &dyn Host, e: pkgpod_engine::Error) -> Response {
    match app.failed(&e) {
        Some(f) => err(f.status(), f.to_string()),
        None => err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

/// A task that panicked (the server logged it).
fn internal() -> Response {
    let f = pkgpod_proto::Failed::default();
    err(f.status(), f.to_string())
}

/// `/-/package/<name>/dist-tags[/<tag>]`: list, set (the body is the
/// version as a JSON string), remove; a set or a removal that changes
/// the tag is audited as the API's `dist-tag` operation is (`change`,
/// in the operation's words: `hello@beta -> 1.0.0`).
async fn dist_tags(app: &Arc<dyn Host>, a: &Ask, rest: &[String], req: Request) -> Response {
    let Some((name, tail)) = split_name(rest) else {
        return not_found();
    };
    let method = req.method().clone();
    match (tail, &method) {
        ([d], m) if d == "dist-tags" && (*m == Method::GET || *m == Method::HEAD) => {
            let Some(v) = a.current.clone() else {
                return not_found();
            };
            // The packument's: the tags of versions hidden or quarantined
            // left out, latest moved to the highest one left.
            let (app2, n2, r2) = (app.clone(), name.clone(), a.repo.clone());
            let tags = pkgpod_proto::client::spawn_blocking(move || {
                let p = packages(&*app2, &v, &n2);
                if !p.tags.contains_key(&n2) {
                    return None;
                }
                let hidden = app2.hidden(&r2);
                crate::packument(&n2, &p, "", hidden.versions(&n2)).map(|d| d["dist-tags"].clone())
            })
            .await
            .ok()
            .flatten();
            match tags {
                Some(t) => reply(StatusCode::OK, t),
                None => not_found(),
            }
        }
        ([d, tag], m) if d == "dist-tags" && (*m == Method::PUT || *m == Method::DELETE) => {
            let version = if *m == Method::PUT {
                let Ok(b) = body::to_bytes(req.into_body(), 4096).await else {
                    return err(StatusCode::BAD_REQUEST, "the body is the version, as JSON");
                };
                match serde_json::from_slice::<Value>(&b)
                    .ok()
                    .and_then(|v| v.as_str().map(String::from))
                {
                    Some(v) => Some(v),
                    None => {
                        return err(StatusCode::BAD_REQUEST, "the body is the version, as JSON");
                    }
                }
            } else {
                None
            };
            let (op, params) = match &version {
                Some(v) => (
                    "dist-tag",
                    json!({"package": name, "tag": tag, "version": v}),
                ),
                None => ("dist-tag-rm", json!({"package": name, "tag": tag})),
            };
            let (app2, w) = (app.clone(), a.writer.clone());
            let res = pkgpod_proto::client::spawn_blocking(move || {
                let f = app2.engine().format(&w.repo().format)?.clone();
                // Audited as a change of the repository the request
                // found, as a publish is; a tag already on its version
                // changes nothing: no row.
                w.change("change", Box::new(|cx, e| f.op(cx, op, &params, e)))
            })
            .await;
            match res {
                Ok(Ok(_)) => reply(StatusCode::OK, json!({"ok": true})),
                Ok(Err(pkgpod_engine::Error::NotFound(m) | pkgpod_engine::Error::Deleted(m))) => {
                    err(StatusCode::NOT_FOUND, m)
                }
                Ok(Err(e)) => engine_err(&**app, e),
                Err(_) => internal(),
            }
        }
        _ => not_found(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkgpod_proto::refuse::refuse;

    fn repo(name: &str, kind: Kind) -> RepoInfo {
        RepoInfo {
            id: 1,
            name: name.into(),
            format: "npm".into(),
            kind,
            storage: String::new(),
            storage_path: Default::default(),
            settings: json!({}),
            current: None,
            created: 0,
        }
    }

    /// Search's latest is the packument's: the tagged one where it is
    /// left, else the highest release left (by semver, not by text),
    /// else the highest left; none where none is.
    #[test]
    fn search_latest_leaves_withheld_versions_out() {
        let vs = |l: &[&str]| l.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        let all = vs(&["1.0.0", "1.10.0", "1.9.0", "2.0.0-rc.1"]);
        assert_eq!(latest_left(Some("1.9.0"), all.iter()), Some("1.9.0"));
        let left = vs(&["1.0.0", "1.10.0", "2.0.0-rc.1"]);
        assert_eq!(latest_left(Some("1.9.0"), left.iter()), Some("1.10.0"));
        assert_eq!(latest_left(None, left.iter()), Some("1.10.0"));
        let pre = vs(&["2.0.0-rc.1", "2.0.0-rc.2"]);
        assert_eq!(latest_left(Some("1.0.0"), pre.iter()), Some("2.0.0-rc.2"));
        assert_eq!(latest_left(Some("1.0.0"), [].iter()), None);
    }

    /// An answer's status, its headers (sorted, but the date) and its
    /// body.
    async fn seen(r: Response) -> (u16, Vec<(String, String)>, String) {
        let st = r.status().as_u16();
        let mut h: Vec<(String, String)> = r
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
            .collect();
        let b = body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        let b = String::from_utf8(b.to_vec()).unwrap();
        h.push(("content-length".into(), b.len().to_string()));
        h.sort();
        (st, h, b)
    }

    /// `npm audit`'s two POSTs are queries, nothing else under them: not
    /// another method, not a path above or below them.
    #[test]
    fn npm_audit_s_posts_are_queries() {
        let v = |p: &str| p.split('/').map(String::from).collect::<Vec<_>>();
        for p in [
            "-/npm/v1/security/advisories/bulk",
            "-/npm/v1/security/audits/quick",
        ] {
            assert!(query(&Method::POST, &v(p)), "{p}");
            for m in [Method::GET, Method::HEAD, Method::PUT, Method::DELETE] {
                assert!(!query(&m, &v(p)), "{m} {p}");
            }
            assert_eq!(route(&Method::POST, &v(p)).need, Need::READ, "{p}");
        }
        for p in [
            "-/npm/v1/security/audits",
            "-/npm/v1/security/audits/quick/x",
            "-/npm/v1/security/advisories",
            "-/v1/search",
            "hello",
            "-/package/hello/dist-tags/beta",
        ] {
            assert!(!query(&Method::POST, &v(p)), "{p}");
        }
        // An unpublish or a deprecation at a revision writes.
        for m in [Method::PUT, Method::DELETE] {
            for p in ["hello/-rev/1-x", "@team/lib/-rev/1-x"] {
                assert_eq!(route(&m, &v(p)).need, Need::WRITE, "{m} {p}");
            }
        }
    }

    /// A publish (or a deprecation, the same `PUT`) and a dist-tag set
    /// may add bytes: the disk guard refuses them while the disk is too
    /// full. What is changed at a revision (an unpublish, the package or
    /// a tarball deleted) adds none, and goes on.
    #[test]
    fn disk_guard_npm_unpublish_adds_no_bytes() {
        let v = |p: &str| p.split('/').map(String::from).collect::<Vec<_>>();
        for (m, p, adds) in [
            (Method::PUT, "hello", true),
            (Method::PUT, "@team/lib", true),
            (Method::PUT, "-/package/hello/dist-tags/beta", true),
            (Method::PUT, "hello/-rev/1-x", false),
            (Method::PUT, "@team/lib/-rev/1-x", false),
            (Method::DELETE, "hello/-rev/1-x", false),
            (Method::DELETE, "hello/-/hello-1.0.0.tgz/-rev/1-x", false),
        ] {
            let r = route(&m, &v(p));
            assert_eq!((r.need, r.adds_bytes), (Need::WRITE, adds), "{m} {p}");
        }
    }

    /// npm's words for the gate's refusals are the answers of today,
    /// byte for byte but the headers the server adds (the date; Vary and
    /// a private Cache-Control where the answer may not be shared): at a
    /// group and a proxy, the hosted registry's errors with the server's
    /// challenge and its words of a write; at a hosted repository, its
    /// own gate's. A caller hidden the repository is told the server's
    /// 404, as at a path no repository holds.
    #[tokio::test]
    async fn rights_npm_words_are_today_s() {
        let json = "application/json";
        let basic = "Basic realm=\"pkgpod\"";
        let bearer = "Bearer realm=\"pkgpod\"";
        // (request, refusal, repository, kind, status, headers, body)
        type Row<'a> = (
            &'a str,
            Refusal,
            &'a str,
            Kind,
            u16,
            &'a [(&'a str, &'a str)],
            &'a str,
        );
        let auth = r#"{"error":"authentication required"}"#;
        let rows: &[Row] = &[
            (
                "npm group ngroup anon",
                Refusal::Unauthenticated,
                "ngroup",
                Kind::Group,
                401,
                &[
                    ("cache-control", "no-cache"),
                    ("content-length", "35"),
                    ("content-type", json),
                    ("www-authenticate", basic),
                ],
                auth,
            ),
            (
                "npm proxy nproxy anon",
                Refusal::Unauthenticated,
                "nproxy",
                Kind::Proxy,
                401,
                &[
                    ("cache-control", "no-cache"),
                    ("content-length", "35"),
                    ("content-type", json),
                    ("www-authenticate", basic),
                ],
                auth,
            ),
            (
                "npm ngroup HEAD /-/v1/search/ noone",
                Refusal::Hidden,
                "ngroup",
                Kind::Group,
                404,
                &[
                    ("content-length", "9"),
                    ("content-type", "text/plain; charset=utf-8"),
                ],
                "Not Found",
            ),
            (
                "npm publish nproxy noone",
                Refusal::ReadThrough,
                "nproxy",
                Kind::Proxy,
                405,
                &[
                    ("allow", "GET, HEAD"),
                    ("cache-control", "no-cache"),
                    ("content-length", "46"),
                    ("content-type", json),
                ],
                r#"{"error":"nproxy is a proxy: it is read only"}"#,
            ),
            (
                "npm group ngall writes noone",
                Refusal::ReadThrough,
                "ngall",
                Kind::Group,
                405,
                &[
                    ("allow", "GET, HEAD"),
                    ("cache-control", "no-cache"),
                    ("content-length", "45"),
                    ("content-type", json),
                ],
                r#"{"error":"ngall is a group: it is read only"}"#,
            ),
            (
                "npm npub/-/whoami anon",
                Refusal::Unauthenticated,
                "npub",
                Kind::Hosted,
                401,
                &[
                    ("cache-control", "no-cache"),
                    ("content-length", "35"),
                    ("content-type", json),
                    ("www-authenticate", bearer),
                ],
                auth,
            ),
            (
                "npm publish npub noone",
                Refusal::Forbidden,
                "npub",
                Kind::Hosted,
                403,
                &[
                    ("cache-control", "no-cache"),
                    ("content-length", "35"),
                    ("content-type", json),
                ],
                r#"{"error":"no write access to npub"}"#,
            ),
        ];
        for &(case, why, name, kind, status, headers, body) in rows {
            let at = repo(name, kind);
            let r = Refused {
                why,
                repo: &at,
                name,
            };
            let want: Vec<(String, String)> = headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            assert_eq!(
                seen(refuse(&Refusals, &r)).await,
                (status, want, body.to_string()),
                "{case}"
            );
        }
    }
}
