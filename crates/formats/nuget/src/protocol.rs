// SPDX-License-Identifier: AGPL-3.0-only

//! The NuGet V3 API of a NuGet repository: the service index
//! (index.json), the flat container (versions, .nupkg, .nuspec),
//! registrations and search, made per request from the version asked
//! (the current one, or a label's at `<repo>/@<label>/`, read-only);
//! push (PUT api/v2/package) and delete, which unlists. What it needs
//! of the server it runs in comes through [`Host`]; the server hands
//! requests to [`handle`] once the rights their routes declare
//! ([`route`]) let them on, with the caller of their key ([`KEY`])
//! where they send one, and words its refusals in the feed's
//! ([`Refusals`]).

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::{Kept, versions};
use http::{Method, StatusCode};
use pkgpod_engine::format::Hidden;
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{RepoInfo, Upload, Version};
use pkgpod_proto::body::{Request, Response};
use pkgpod_proto::form::Form;
use pkgpod_proto::host::Host;
use pkgpod_proto::reply::text;
use pkgpod_proto::route::{Credential, Label, Route};
use pkgpod_proto::{Caller, Need, Refusal, Refuse, Refused};
use serde_json::{Value, json};

fn reply(st: StatusCode, v: Value) -> Response {
    let mut r = pkgpod_proto::reply::json(st, &v);
    pkgpod_proto::cache::set(r.headers_mut(), pkgpod_proto::cache::Class::Answer, st);
    r
}

fn not_found() -> Response {
    text(StatusCode::NOT_FOUND, "not found")
}

/// The key nuget push and delete send, a token in X-NuGet-ApiKey, in
/// place of the caller's credentials: every route of a feed declares
/// it (the note at its address too), and the server reads it first,
/// before it takes the label: its caller asks from then on, with its
/// role. One that is no one's is refused 403 (a failed login).
pub const KEY: Credential = Credential::ApiKey("x-nuget-apikey");

/// What a request declares to the server's rights gate, by its method
/// (past a label, which every route takes; the key read first,
/// [`KEY`]): a read (GET, HEAD) needs read, and any other method
/// writes (a push, an unlist; another is not found, to who may write).
pub fn route(method: &Method) -> Route {
    let need = if matches!(*method, Method::GET | Method::HEAD) {
        Need::READ
    } else {
        Need::WRITE
    };
    Route::new(need).label(Label::Leading).credential(KEY)
}

/// The feed's words for the gate's refusals, in plain text; a 401 with
/// the server's Basic challenge (dotnet sends its key or credentials
/// after it).
pub struct Refusals;

impl Refuse for Refusals {
    fn refusal(&self, r: &Refused<'_>) -> Response {
        let st = pkgpod_proto::refuse::status(r.why);
        match r.why {
            Refusal::Unauthenticated => text(st, "authentication required"),
            Refusal::Forbidden => text(st, format!("no write access to {}", r.repo.name)),
            Refusal::LabelReadOnly => text(st, "a labelled version is read-only"),
            Refusal::Hidden | Refusal::ReadThrough => pkgpod_proto::refuse::server(r),
        }
    }
}

pub struct Ask {
    pub repo: RepoInfo,
    pub version: Option<Version>,
    pub rel: Vec<String>,
    /// The feed's URL as the request reached it, ending in `/`.
    pub base: String,
    /// Who asks: the caller of the request's key ([`KEY`]) where it
    /// sends one.
    pub caller: Caller,
}

pub async fn handle(app: Arc<dyn Host>, a: Ask, req: Request) -> Response {
    let method = req.method().clone();
    let rel: Vec<String> = a.rel.clone();
    let r: Vec<&str> = rel.iter().map(String::as_str).collect();
    let reading = method == Method::GET || method == Method::HEAD;
    let base = a.base.clone();
    match (r.as_slice(), &method) {
        (["index.json"], _) if reading => reply(StatusCode::OK, service_index(&base)),
        (["v3-flatcontainer", id, "index.json"], _) if reading => {
            let vs = kept(&app, &a, id).await;
            let hidden = hidden(&app, &a).await;
            match flat_index(&vs, &hidden) {
                Some(index) => reply(StatusCode::OK, index),
                None => not_found(),
            }
        }
        (["v3-flatcontainer", id, ver, file], _) if reading => {
            let vs = kept(&app, &a, id).await;
            let Some(k) = vs.iter().find(|k| k.version.eq_ignore_ascii_case(ver)) else {
                return not_found();
            };
            let stem = format!("{}.{}", id.to_ascii_lowercase(), ver.to_ascii_lowercase());
            if *file == format!("{stem}.nupkg") {
                app.serve_counted(
                    &a.repo,
                    "",
                    a.repo.store().path(&k.sha256),
                    k.sha256,
                    file,
                    req,
                )
                .await
            } else if *file == format!("{stem}.nuspec") {
                match k.nuspec() {
                    Some(d) => {
                        app.serve_counted(&a.repo, "", a.repo.store().path(&d), d, file, req)
                            .await
                    }
                    None => not_found(),
                }
            } else {
                not_found()
            }
        }
        (["registration", id, "index.json"], _) if reading => {
            let vs = kept(&app, &a, id).await;
            let hidden = hidden(&app, &a).await;
            match registration(&base, id, &vs, &hidden) {
                Some(index) => reply(StatusCode::OK, index),
                None => not_found(),
            }
        }
        // A version's leaf, where the index and search point.
        (["registration", id, leaf], _) if reading => {
            let Some(ver) = leaf.strip_suffix(".json") else {
                return not_found();
            };
            let vs = kept(&app, &a, id).await;
            match vs.iter().find(|k| k.version.eq_ignore_ascii_case(ver)) {
                Some(k) => reply(StatusCode::OK, registration_leaf(&base, k)),
                None => not_found(),
            }
        }
        (["query"], _) if reading => search(&app, &a, req.uri().query().unwrap_or("")).await,
        (["api", "v2", "package"], &Method::PUT) => push(&app, &a, req, false).await,
        (["api", "v2", "symbolpackage"], &Method::PUT) => push(&app, &a, req, true).await,
        (["api", "v2", "package", id, ver], &Method::DELETE) => {
            let (app2, r, actor) = (app.clone(), a.repo.clone(), a.caller.name().to_string());
            let (id, ver, who) = (id.to_string(), ver.to_string(), a.caller.clone());
            let res = pkgpod_proto::client::spawn_blocking(move || {
                // As its push's: whether it administers the repository.
                let by = pkgpod_engine::Actor {
                    name: &actor,
                    reads: None,
                    admin: who.admin(&r),
                };
                app2.engine()
                    .change(&r, by, |_, e| crate::Nuget::list(e, &id, &ver, false))
                    // A version unlisted before changes nothing: no row.
                    .inspect(|o| {
                        if o.version.is_some() {
                            app2.audit_in(&actor, "unlist", &r, &o.summary);
                        }
                    })
            })
            .await;
            match res {
                Ok(Ok(_)) => pkgpod_proto::reply::status(StatusCode::NO_CONTENT),
                Ok(Err(pkgpod_engine::Error::NotFound(m) | pkgpod_engine::Error::Deleted(m))) => {
                    text(StatusCode::NOT_FOUND, m)
                }
                Ok(Err(e)) => engine_err(&*app, e),
                Err(_) => internal(),
            }
        }
        _ => not_found(),
    }
}

fn service_index(base: &str) -> Value {
    let res = |id: String, types: &[&str]| -> Vec<Value> {
        types
            .iter()
            .map(|t| json!({"@id": id, "@type": t}))
            .collect()
    };
    let mut r = Vec::new();
    r.extend(res(
        format!("{base}v3-flatcontainer/"),
        &["PackageBaseAddress/3.0.0"],
    ));
    r.extend(res(
        format!("{base}api/v2/package"),
        &["PackagePublish/2.0.0"],
    ));
    r.extend(res(
        format!("{base}api/v2/symbolpackage"),
        &["SymbolPackagePublish/4.9.0"],
    ));
    r.extend(res(
        format!("{base}registration/"),
        &[
            "RegistrationsBaseUrl",
            "RegistrationsBaseUrl/3.0.0-rc",
            "RegistrationsBaseUrl/3.0.0-beta",
            "RegistrationsBaseUrl/3.4.0",
            "RegistrationsBaseUrl/3.6.0",
        ],
    ));
    r.extend(res(
        format!("{base}query"),
        &[
            "SearchQueryService",
            "SearchQueryService/3.0.0-rc",
            "SearchQueryService/3.0.0-beta",
            "SearchQueryService/3.5.0",
        ],
    ));
    json!({"version": "3.0.0", "resources": r})
}

/// The versions of package `id` in the version asked, oldest first.
async fn kept(app: &Arc<dyn Host>, a: &Ask, id: &str) -> Vec<Kept> {
    let Some(v) = a.version.clone() else {
        return Vec::new();
    };
    if crate::check_id(id).is_err() {
        return Vec::new();
    }
    let (app2, lower) = (app.clone(), id.to_ascii_lowercase());
    pkgpod_proto::client::spawn_blocking(move || {
        let leaves = app2
            .engine()
            .objects()
            .walk(&v.root, &lower)
            .unwrap_or_default();
        versions(&leaves)
    })
    .await
    .unwrap_or_default()
}

/// The package versions the repository asked leaves out of its indexes
/// ([`Host::hidden`]).
async fn hidden(app: &Arc<dyn Host>, a: &Ask) -> Arc<Hidden> {
    let (app2, r) = (app.clone(), a.repo.clone());
    pkgpod_proto::client::spawn_blocking(move || app2.hidden(&r))
        .await
        .unwrap_or_default()
}

/// A package's flat container index of versions `vs` ([`kept`]): the
/// versions, in lower case, but those `hidden` leaves out. None where
/// none is left.
fn flat_index(vs: &[Kept], hidden: &Hidden) -> Option<Value> {
    let list: Vec<String> = vs
        .iter()
        .filter(|k| !hidden.hides(&k.id, &k.version))
        .map(|k| k.version.to_ascii_lowercase())
        .collect();
    (!list.is_empty()).then(|| json!({"versions": list}))
}

fn content_url(base: &str, k: &Kept) -> String {
    let (id, v) = (k.id.to_ascii_lowercase(), k.version.to_ascii_lowercase());
    format!("{base}v3-flatcontainer/{id}/{v}/{id}.{v}.nupkg")
}

/// A version as registrations give it: in the index's page, and as
/// its own leaf document at its `@id`.
fn registration_leaf(base: &str, k: &Kept) -> Value {
    let reg = format!("{base}registration/{}/", k.id.to_ascii_lowercase());
    let s = |f: &str| k.meta.get(f).cloned().unwrap_or(json!(""));
    let leaf = format!("{reg}{}.json", k.version.to_ascii_lowercase());
    json!({
        "@id": leaf,
        "catalogEntry": {
            "@id": leaf,
            "id": k.id,
            "version": k.version,
            "authors": s("authors"),
            "description": s("description"),
            "title": s("title"),
            "tags": s("tags"),
            "projectUrl": s("projectUrl"),
            "listed": k.listed(),
            "packageContent": content_url(base, k),
            "dependencyGroups": k.meta.get("dependencyGroups").cloned().unwrap_or(json!([])),
        },
        "listed": k.listed(),
        "packageContent": content_url(base, k),
        "registration": format!("{reg}index.json"),
    })
}

/// The registration index of package `id`, of its versions `vs`
/// ([`kept`]) but those `hidden` leaves out (a leaf of one is served
/// still). None where none is left.
fn registration(base: &str, id: &str, vs: &[Kept], hidden: &Hidden) -> Option<Value> {
    let vs: Vec<&Kept> = vs
        .iter()
        .filter(|k| !hidden.hides(&k.id, &k.version))
        .collect();
    if vs.is_empty() {
        return None;
    }
    let lower = id.to_ascii_lowercase();
    let reg = format!("{base}registration/{lower}/");
    let items: Vec<Value> = vs.iter().map(|k| registration_leaf(base, k)).collect();
    let (lo, hi) = (
        vs.first().map_or(String::new(), |k| k.version.clone()),
        vs.last().map_or(String::new(), |k| k.version.clone()),
    );
    Some(json!({
        "@id": format!("{reg}index.json"),
        "count": 1,
        "items": [{
            "@id": format!("{reg}index.json#page/{lo}/{hi}"),
            "count": items.len(),
            "lower": lo,
            "upper": hi,
            "items": items,
        }],
    }))
}

async fn search(app: &Arc<dyn Host>, a: &Ask, query: &str) -> Response {
    let p = pkgpod_proto::query::params(query);
    let s = |k: &str| p.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let q = s("q").to_ascii_lowercase();
    let skip: usize = s("skip").parse().unwrap_or(0);
    let take: usize = s("take").parse().unwrap_or(20).min(1000);
    let pre = s("prerelease") == "true";
    let Some(v) = a.version.clone() else {
        return reply(StatusCode::OK, json!({"totalHits": 0, "data": []}));
    };
    // Lane w (P9f): the versions hidden or quarantined are not listed,
    // as the indexes leave them out.
    let hidden = hidden(app, a).await;
    let app2 = app.clone();
    let mut by: BTreeMap<String, Vec<(String, Entry)>> = BTreeMap::new();
    let leaves = pkgpod_proto::client::spawn_blocking(move || {
        app2.engine()
            .objects()
            .walk(&v.root, "")
            .unwrap_or_default()
    })
    .await
    .unwrap_or_default();
    for (path, e) in leaves {
        if let Some((id, _)) = path.split_once('/') {
            by.entry(id.to_string())
                .or_default()
                .push((path.clone(), e));
        }
    }
    let base = &a.base;
    let mut data = Vec::new();
    for (id, leaves) in by {
        if !q.split_whitespace().all(|w| id.contains(w)) {
            continue;
        }
        let vs: Vec<Kept> = versions(&leaves)
            .into_iter()
            .filter(|k| k.listed() && (pre || !k.version.contains('-')))
            .filter(|k| !hidden.hides(&k.id, &k.version))
            .collect();
        let Some(top) = vs.last() else {
            continue;
        };
        let reg = format!("{base}registration/{id}/");
        data.push(json!({
            "@id": format!("{reg}index.json"),
            "@type": "Package",
            "registration": format!("{reg}index.json"),
            "id": top.id,
            "version": top.version,
            "description": top.meta.get("description").cloned().unwrap_or(json!("")),
            "authors": authors(&top.meta),
            "totalDownloads": 0,
            "versions": vs.iter().map(|k| json!({
                "version": k.version,
                "downloads": 0,
                "@id": format!("{reg}{}.json", k.version.to_ascii_lowercase()),
            })).collect::<Vec<_>>(),
        }));
    }
    let total = data.len();
    let data: Vec<Value> = data.into_iter().skip(skip).take(take).collect();
    reply(StatusCode::OK, json!({"totalHits": total, "data": data}))
}

/// The authors a .nuspec lists (one string, comma-separated), one by
/// one, as search gives them.
fn authors(meta: &Value) -> Vec<String> {
    meta.get("authors")
        .and_then(Value::as_str)
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(String::from)
        .collect()
}

async fn push(app: &Arc<dyn Host>, a: &Ask, req: Request, symbols: bool) -> Response {
    let mut m = match Form::of(req, pkgpod_proto::body::MAX_UPLOAD) {
        Ok(m) => m,
        Err(e) => {
            return text(
                StatusCode::BAD_REQUEST,
                format!("not a package upload: {e}"),
            );
        }
    };
    // The package is the form's (first) file.
    let field = match m.next_field().await {
        Ok(Some(f)) => f,
        Ok(None) => return text(StatusCode::BAD_REQUEST, "no package in the upload"),
        Err(e) => return text(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let stored = app.store_body(a.repo.store(), field.into_body(), crate::MAX_NUPKG);
    let up = match stored.await {
        Ok((sha256, size)) => Upload {
            sha256,
            size,
            filename: None,
        },
        Err(e) => return text(e.status(), e.to_string()),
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
            .upload(&r, &up, &json!({"symbols": symbols}), by)
            // The same package again changes nothing: no row.
            .inspect(|o| {
                if o.version.is_some() {
                    app2.audit_in(&actor, "push", &r, &o.summary);
                }
            })
    })
    .await;
    match res {
        Ok(Ok(o)) if o.held.is_some() => pkgpod_proto::reply::held(&a.repo.name, &o).expect("held"),
        Ok(Ok(o)) if o.version.is_some() => text(StatusCode::CREATED, o.summary),
        Ok(Ok(o)) => text(StatusCode::ACCEPTED, o.summary),
        Ok(Err(pkgpod_engine::Error::Conflict(m))) => text(StatusCode::CONFLICT, m),
        // Symbols of a version not here.
        Ok(Err(pkgpod_engine::Error::NotFound(m) | pkgpod_engine::Error::Deleted(m))) => {
            text(StatusCode::NOT_FOUND, m)
        }
        Ok(Err(e)) => engine_err(&**app, e),
        Err(_) => internal(),
    }
}

/// An error of the engine not answered by its kind: the server's own
/// failure (its store, its database) in words that name no path
/// ([`Host::failed`]), the client's refused (400) in its words.
fn engine_err(app: &dyn Host, e: pkgpod_engine::Error) -> Response {
    match app.failed(&e) {
        Some(f) => text(f.status(), f.to_string()),
        None => text(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

/// A task that panicked (the server logged it).
fn internal() -> Response {
    let f = pkgpod_proto::Failed::default();
    text(f.status(), f.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept(id: &str, version: &str) -> Kept {
        Kept {
            id: id.into(),
            version: version.into(),
            meta: json!({"id": id, "version": version}),
            sha256: pkgpod_base::Digest::of(version.as_bytes()),
            size: 1,
        }
    }

    /// The flat container index and the registration index leave out the
    /// versions asked, by the id and version as packed; none left, none.
    /// With none left out they are as before.
    #[test]
    fn versions_left_out_of_the_indexes() {
        let vs = [
            kept("Acme.Hello", "1.0.0"),
            kept("Acme.Hello", "1.1.0-Beta"),
        ];
        let none = Hidden::none();
        assert_eq!(
            flat_index(&vs, none),
            Some(json!({"versions": ["1.0.0", "1.1.0-beta"]}))
        );
        let all = registration("http://h/", "acme.hello", &vs, none).unwrap();
        let reg = "http://h/registration/acme.hello/";
        assert_eq!(
            all["items"][0]["@id"],
            format!("{reg}index.json#page/1.0.0/1.1.0-Beta")
        );
        assert_eq!(
            all["items"][0]["items"][1],
            registration_leaf("http://h/", &vs[1])
        );
        let some: Hidden = [("Acme.Hello", "1.1.0-Beta")].into_iter().collect();
        assert_eq!(flat_index(&vs, &some), Some(json!({"versions": ["1.0.0"]})));
        let left = registration("http://h/", "acme.hello", &vs, &some).unwrap();
        assert_eq!(left["items"][0]["count"], 1);
        assert_eq!(left["items"][0]["upper"], "1.0.0");
        assert_eq!(
            left["items"][0]["items"],
            json!([registration_leaf("http://h/", &vs[0])])
        );
        let every: Hidden = [("Acme.Hello", "1.0.0"), ("Acme.Hello", "1.1.0-Beta")]
            .into_iter()
            .collect();
        assert_eq!(flat_index(&vs, &every), None);
        assert_eq!(registration("http://h/", "acme.hello", &vs, &every), None);
    }
}
