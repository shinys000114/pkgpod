// SPDX-License-Identifier: AGPL-3.0-only

//! The cargo registry endpoints of a cargo repository: the sparse index
//! (`index/config.json`, `index/<prefix>/<name>`, made per request from
//! the current version), downloads, `cargo publish`, yank and unyank, and
//! search. A labelled version is a read-only registry of its own at
//! `<repo>/@<label>/`. What it needs of the server it runs in comes
//! through [`Host`]; the server hands requests to [`handle`], once the
//! rights its routes declare ([`route`]) let them on, and words its
//! refusals in cargo's ([`Refusals`]).

use std::sync::Arc;

use crate::{VersionMeta, index_file, version_path};
use http::{Method, StatusCode};
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{Kind, RepoInfo, Version};
use pkgpod_proto::body::{self, Request, Response};
use pkgpod_proto::route::{Label, Route, unlabelled};
use serde_json::{Value, json};

use pkgpod_proto::host::Writer;
use pkgpod_proto::{Need, Refusal, Refuse, Refused, Role};

fn reply(st: StatusCode, v: Value) -> Response {
    let mut r = pkgpod_proto::reply::json(st, &v);
    pkgpod_proto::cache::set(r.headers_mut(), pkgpod_proto::cache::Class::Answer, st);
    r
}

/// An error as cargo shows it.
fn err(st: StatusCode, msg: impl Into<String>) -> Response {
    reply(st, json!({"errors": [{"detail": msg.into()}]}))
}

fn not_found() -> Response {
    err(StatusCode::NOT_FOUND, "not found")
}

/// What a request declares to the server's rights gate, by its method
/// and its path (past a label, which every route takes): a change of
/// the registry (a publish, a yank or an unyank) writes, the rest
/// reads (an owners change is refused as not offered, to a reader too).
pub fn route(method: &Method, rel: &[String]) -> Route {
    let r: Vec<&str> = unlabelled(rel).iter().map(String::as_str).collect();
    let need = match (r.as_slice(), method) {
        (["api", "v1", "crates", "new"], &Method::PUT)
        | (["api", "v1", "crates", _, _, "yank"], &Method::DELETE)
        | (["api", "v1", "crates", _, _, "unyank"], &Method::PUT) => Need::WRITE,
        _ => Need::READ,
    };
    Route::new(need).label(Label::Leading)
}

/// cargo's words for the gate's refusals: its errors, a 401 with its
/// own challenge (cargo retries with its token after one). A write to
/// its proxies and groups is told they are read through in its errors
/// too, which cargo shows; their other refusals are the server's, as
/// they were.
pub struct Refusals;

impl Refuse for Refusals {
    fn challenge(&self, repo: &RepoInfo) -> Option<&'static str> {
        Some(if matches!(repo.kind, Kind::Proxy | Kind::Group) {
            pkgpod_proto::refuse::BASIC
        } else {
            "Cargo"
        })
    }

    fn refusal(&self, r: &Refused<'_>) -> Response {
        let st = pkgpod_proto::refuse::status(r.why);
        if let Some(words) = pkgpod_proto::refuse::read_through(r) {
            let mut res = err(st, words);
            pkgpod_proto::refuse::allow_reads(&mut res);
            return res;
        }
        if matches!(r.repo.kind, Kind::Proxy | Kind::Group) {
            return pkgpod_proto::refuse::server(r);
        }
        match r.why {
            Refusal::Unauthenticated => err(st, "authentication required"),
            Refusal::Hidden => pkgpod_proto::refuse::server(r),
            Refusal::Forbidden => err(st, format!("no write access to {}", r.repo.name)),
            Refusal::LabelReadOnly => err(st, "a labelled version is read-only"),
            Refusal::ReadThrough => err(st, format!("{} is read only", r.repo.name)),
        }
    }
}

/// What cargo's registry asks of the server it runs in, besides what
/// every format does.
pub trait Host: pkgpod_proto::host::Host {
    /// Who may write to `repo` (its grants of write and above, in their
    /// order), named as grants name them: cargo's owners.
    fn writers(&self, repo: &str) -> Vec<String>;
}

pub struct Ask {
    pub repo: RepoInfo,
    /// The version read: the current one, or a label's.
    pub version: Option<Version>,
    pub rel: Vec<String>,
    /// The registry's URL as the request reached it, ending in `/`.
    pub base: String,
    pub role: Option<Role>,
    /// What the request writes through.
    pub writer: Writer,
}

pub async fn handle(app: Arc<dyn Host>, a: Ask, req: Request) -> Response {
    let method = req.method().clone();
    let rel: Vec<&str> = a.rel.iter().map(String::as_str).collect();
    let reading = method == Method::GET || method == Method::HEAD;
    match (rel.as_slice(), reading) {
        (["index", "config.json"], true) => {
            let base = &a.base;
            let doc = json!({
                "dl": format!("{base}api/v1/crates"),
                "api": base.trim_end_matches('/'),
                "auth-required": !pkgpod_proto::Visibility::of(&a.repo).is_public(),
            });
            text(
                &req,
                "application/json",
                serde_json::to_string(&doc).unwrap(),
            )
        }
        (["index", path @ ..], true) => {
            let Some(name) = path.last() else {
                return not_found();
            };
            // A name that is not a crate name has no index file.
            if index_file(name).as_deref() != Some(path.join("/").as_str())
                || name.to_ascii_lowercase() != *name
            {
                return not_found();
            }
            let Some(v) = a.version.clone() else {
                return not_found();
            };
            let (app2, name2, r2) = (app.clone(), name.to_string(), a.repo.clone());
            let lines = pkgpod_proto::client::spawn_blocking(move || {
                let leaves = app2.engine().objects().walk(&v.root, &name2).ok()?;
                let vs = crate::versions(&leaves);
                let lines = crate::index_lines(&vs, &app2.hidden(&r2));
                (!lines.is_empty()).then_some(lines)
            })
            .await
            .ok()
            .flatten();
            match lines {
                Some(l) => text(&req, "text/plain; charset=utf-8", l),
                None => not_found(),
            }
        }
        (["api", "v1", "crates", name, vers, "download"], true) => {
            let Some(v) = &a.version else {
                return not_found();
            };
            let entry = app
                .engine()
                .objects()
                .resolve(&v.root, &version_path(name, vers));
            let Ok(Some(Entry::Blob { sha256, .. })) = entry else {
                return not_found();
            };
            let file = format!("{name}-{vers}.crate");
            app.serve_counted(
                &a.repo,
                "",
                a.repo.store().path(&sha256),
                sha256,
                &file,
                req,
            )
            .await
        }
        (["api", "v1", "crates", name, "owners"], true) => {
            // Owners are pkgpod's rights: who may write to the registry.
            let Some(v) = &a.version else {
                return not_found();
            };
            let lower = name.to_ascii_lowercase();
            if !matches!(
                app.engine().objects().resolve(&v.root, &lower),
                Ok(Some(Entry::Dir { .. }))
            ) {
                return not_found();
            }
            // Who is granted what is for those who may write: a reader
            // is told no names.
            if a.role < Some(Role::Write) {
                let users =
                    [json!({"id": 1, "login": "pkgpod", "name": "those who may write here"})];
                return reply(StatusCode::OK, json!({ "users": users }));
            }
            let users: Vec<Value> = app
                .writers(&a.repo.name)
                .into_iter()
                .enumerate()
                .map(|(i, w)| json!({"id": i + 1, "login": w, "name": null}))
                .collect();
            reply(StatusCode::OK, json!({"users": users}))
        }
        (["api", "v1", "crates", _, "owners"], false) => err(
            StatusCode::FORBIDDEN,
            "owners are pkgpod's rights: grant write on the repository instead (pkgpod grant)",
        ),
        (["api", "v1", "crates"], true) => {
            search(&app, &a, req.uri().query().unwrap_or("").to_string()).await
        }
        (["api", "v1", "crates", "new"], false) if method == Method::PUT => {
            publish(&app, &a, req).await
        }
        (["api", "v1", "crates", name, vers, op @ ("yank" | "unyank")], false)
            if (method == Method::DELETE && *op == "yank")
                || (method == Method::PUT && *op == "unyank") =>
        {
            let w = a.writer.clone();
            let (name, vers, yank) = (name.to_string(), vers.to_string(), *op == "yank");
            // A version yanked (or unyanked) before changes nothing: no row.
            let res = pkgpod_proto::client::spawn_blocking(move || {
                w.change(
                    "yank",
                    Box::new(|_, e| crate::Cargo::yank(e, &name, &vers, yank)),
                )
            })
            .await;
            match res {
                Ok(Ok(_)) => reply(StatusCode::OK, json!({"ok": true})),
                Ok(Err(pkgpod_engine::Error::NotFound(m) | pkgpod_engine::Error::Deleted(m))) => {
                    err(StatusCode::NOT_FOUND, m)
                }
                Ok(Err(e)) => engine_err(&*app, e),
                Err(_) => internal(),
            }
        }
        // Owners and the rest: not offered.
        _ => not_found(),
    }
}

/// A generated text with an ETag of its content, revalidated: an
/// index document ([`pkgpod_proto::reply::document`]).
fn text(req: &Request, ctype: &'static str, body: String) -> Response {
    pkgpod_proto::reply::document(req.headers(), req.method() == Method::HEAD, ctype, body)
}

async fn publish(app: &Arc<dyn Host>, a: &Ask, req: Request) -> Response {
    let body = match body::to_bytes(req.into_body(), crate::MAX_PUBLISH).await {
        Ok(b) => b,
        Err(_) => {
            return err(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("a publish is at most {} MiB", crate::MAX_PUBLISH >> 20),
            );
        }
    };
    let (app2, w) = (app.clone(), a.writer.clone());
    let repo = a.writer.repo().name.clone();
    let res = pkgpod_proto::client::spawn_blocking(
        move || -> Result<pkgpod_engine::Outcome, (StatusCode, String)> {
            let p = crate::parse_publish(&body, pkgpod_base::now())
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            let (sha, size) = w
                .repo()
                .store()
                .put_bytes(&body[p.krate.clone()])
                .map_err(|e| {
                    let e = app2.store_failed(&e);
                    (e.status(), e.to_string())
                })?;
            drop(body);
            // Into the repository the request found, not one made again
            // under its name since.
            match w.change(
                "publish",
                Box::new(|_, e| crate::Cargo::add(e, &p, sha, size)),
            ) {
                Ok(o) => Ok(o),
                Err(pkgpod_engine::Error::Conflict(m)) => Err((StatusCode::CONFLICT, m)),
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
        // Held for review: accepted, with why among the warnings cargo
        // prints.
        Ok(Ok(o)) if o.held.is_some() => {
            let said = pkgpod_proto::reply::held_text(&repo, &o).unwrap_or_default();
            let mut r = reply(
                StatusCode::ACCEPTED,
                json!({"warnings": {"invalid_categories": [], "invalid_badges": [], "other": [said]}}),
            );
            pkgpod_proto::reply::set_held(&mut r, &o);
            r
        }
        Ok(Ok(_)) => reply(
            StatusCode::OK,
            json!({"warnings": {"invalid_categories": [], "invalid_badges": [], "other": []}}),
        ),
        Ok(Err((st, m))) => err(st, m),
        Err(_) => internal(),
    }
}

/// An error of the engine not answered by its kind: the client's
/// refused (400), the server's own failure in words that name no path.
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

/// A search as `cargo search` asks it, paged as crates.io pages it.
struct Search {
    /// The words asked, lowercased.
    q: String,
    /// The page, from 1: 1 if not given, not a number or 0.
    page: usize,
    /// Hits a page: 10 if not given, 1 to 100.
    per_page: usize,
}

impl Search {
    fn parse(query: &str) -> Search {
        let mut s = Search {
            q: String::new(),
            page: 1,
            per_page: 10,
        };
        for (k, v) in query.split('&').filter_map(|p| p.split_once('=')) {
            let v = String::from_utf8_lossy(&pkgpod_base::percent::percent_decode(
                &v.replace('+', " "),
            ))
            .to_string();
            match k {
                "q" => s.q = v.to_ascii_lowercase(),
                "page" => s.page = v.parse().unwrap_or(1).max(1),
                "per_page" => s.per_page = v.parse().unwrap_or(10).clamp(1, 100),
                _ => {}
            }
        }
        s
    }

    /// The answer: the page's hits and the count of all of them, a page
    /// past the end an empty list.
    fn answer(&self, hits: Vec<Value>) -> Value {
        let total = hits.len();
        let from = (self.page - 1).saturating_mul(self.per_page);
        let crates: Vec<Value> = hits.into_iter().skip(from).take(self.per_page).collect();
        json!({"crates": crates, "meta": {"total": total}})
    }
}

/// `cargo search`: crates whose name holds the words asked.
async fn search(app: &Arc<dyn Host>, a: &Ask, query: String) -> Response {
    let ask = Search::parse(&query);
    let Some(v) = a.version.clone() else {
        return reply(StatusCode::OK, ask.answer(Vec::new()));
    };
    let q = ask.q.clone();
    let app2 = app.clone();
    let found = pkgpod_proto::client::spawn_blocking(move || {
        let leaves = app2
            .engine()
            .objects()
            .walk(&v.root, "")
            .unwrap_or_default();
        let mut by: std::collections::BTreeMap<String, Vec<(String, Entry)>> = Default::default();
        for (p, e) in leaves {
            if let Some((c, _)) = p.split_once('/') {
                by.entry(c.to_string()).or_default().push((p.clone(), e));
            }
        }
        let words: Vec<String> = q
            .split(|c: char| c.is_whitespace() || c == '_' || c == '-')
            .filter(|w| !w.is_empty())
            .map(String::from)
            .collect();
        let mut out = Vec::new();
        for (c, leaves) in by {
            if !words.iter().all(|w| c.contains(w.as_str())) {
                continue;
            }
            let vs = crate::versions(&leaves);
            let live: Vec<&(VersionMeta, _, _)> = vs.iter().filter(|x| !x.0.yanked).collect();
            if let Some((m, _, _)) = live.last().copied().or(vs.last()) {
                out.push(json!({
                    "name": m.name(),
                    "max_version": m.vers(),
                    "description": m.description,
                }));
            }
        }
        out
    })
    .await
    .unwrap_or_default();
    reply(StatusCode::OK, ask.answer(found))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header;

    /// A search's page is cut as crates.io cuts it: `per_page` hits (10
    /// if not given, 1 to 100) from `page` (1 if not given, not a number
    /// or 0), and the total counts every hit, a page past the end too.
    #[test]
    fn search_pages_its_hits() {
        let hits: Vec<Value> = (0..25)
            .map(|i| json!({"name": format!("c{i:02}")}))
            .collect();
        let huge = format!("q=c&page={}", usize::MAX);
        for (q, want) in [
            ("q=c", 0..10),
            ("q=c&page=1", 0..10),
            ("q=c&page=2", 10..20),
            ("q=c&page=3", 20..25),
            ("q=c&page=4", 25..25),
            ("q=c&per_page=2&page=2", 2..4),
            ("q=c&page=3&per_page=2", 4..6),
            ("q=c&per_page=0&page=3", 2..3),
            ("q=c&per_page=500", 0..25),
            ("q=c&per_page=500&page=2", 25..25),
            ("q=c&page=0", 0..10),
            ("q=c&page=x", 0..10),
            ("q=c&page=-1", 0..10),
            (huge.as_str(), 25..25),
        ] {
            let v = Search::parse(q).answer(hits.clone());
            let names: Vec<&str> = v["crates"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c["name"].as_str().unwrap())
                .collect();
            let want: Vec<String> = want.map(|i| format!("c{i:02}")).collect();
            assert_eq!(
                (names, &v["meta"]["total"]),
                (want.iter().map(String::as_str).collect(), &json!(25)),
                "{q}"
            );
        }
        // One hit: its second page is empty, with the hit counted.
        let one = vec![json!({"name": "hello_pod"})];
        assert_eq!(
            Search::parse("q=hello&page=2").answer(one),
            json!({"crates": [], "meta": {"total": 1}})
        );
        assert_eq!(Search::parse("q=HELLO+pod&page=2").q, "hello pod");
    }

    /// A generated text (an index file, config.json) answers an
    /// If-None-Match that names its ETag (weakly too) or any with a 304
    /// that carries the ETag and Cache-Control its 200 has, by GET and
    /// HEAD, and no body nor a body's headers; another ETag gets the
    /// text again.
    #[test]
    fn a_text_s_304_keeps_its_validator() {
        let doc = r#"{"dl":"http://127.0.0.1/cpub/api/v1/crates"}"#;
        let ask = |method: &Method, inm: Option<&str>| {
            let mut b = http::Request::builder()
                .method(method)
                .uri("/cpub/index/config.json");
            if let Some(v) = inm {
                b = b.header(header::IF_NONE_MATCH, v);
            }
            text(
                &b.body(body::empty()).unwrap(),
                "application/json",
                doc.to_string(),
            )
        };
        let said = |r: &Response, k: header::HeaderName| {
            r.headers().get(k).map(|v| v.to_str().unwrap().to_string())
        };
        let ok = ask(&Method::GET, None);
        assert_eq!(ok.status(), StatusCode::OK);
        let (etag, cc) = (said(&ok, header::ETAG), said(&ok, header::CACHE_CONTROL));
        assert!(etag.is_some() && cc.is_some(), "{:?}", ok.headers());
        let tag = etag.clone().unwrap();
        let weak = format!("W/{tag}");
        for method in [Method::GET, Method::HEAD] {
            for inm in [tag.as_str(), weak.as_str(), "*", "\"other\", *"] {
                let r = ask(&method, Some(inm));
                assert_eq!(
                    (
                        r.status(),
                        said(&r, header::ETAG),
                        said(&r, header::CACHE_CONTROL),
                        said(&r, header::CONTENT_TYPE),
                        said(&r, header::CONTENT_LENGTH),
                    ),
                    (
                        StatusCode::NOT_MODIFIED,
                        etag.clone(),
                        cc.clone(),
                        None,
                        None
                    ),
                    "{method} If-None-Match {inm}"
                );
            }
            let r = ask(&method, Some("\"other\""));
            assert_eq!(
                (
                    r.status(),
                    said(&r, header::ETAG),
                    said(&r, header::CACHE_CONTROL),
                    said(&r, header::CONTENT_LENGTH),
                ),
                (
                    StatusCode::OK,
                    etag.clone(),
                    cc.clone(),
                    Some(doc.len().to_string())
                ),
                "{method} If-None-Match of another"
            );
        }
    }
}
