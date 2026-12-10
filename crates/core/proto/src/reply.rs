// SPDX-License-Identifier: AGPL-3.0-only

//! Replies of the shapes every format gives: a status alone, a text, a
//! JSON value, each with the headers axum's reply of it had (a format
//! adds its own after); and a document made anew for each request,
//! revalidated by an ETag of its bytes.

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde_json::Value;

use crate::body::{self, Response};
use crate::cache::{self, Class};

/// A status, no body.
pub fn status(st: StatusCode) -> Response {
    let mut r = Response::new(body::empty());
    *r.status_mut() = st;
    r
}

/// A text, as `text/plain; charset=utf-8` (axum's `(StatusCode, String)`).
pub fn text(st: StatusCode, msg: impl Into<String>) -> Response {
    let mut r = Response::new(body::full(msg.into()));
    *r.status_mut() = st;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

/// The header that names the held change an upload became: its id.
pub const HELD_HEADER: &str = "x-pkgpod-held";

/// Where an admin of repository `repo` reviews its held change `id`.
pub fn held_path(repo: &str, id: i64) -> String {
    format!("/r/{repo}/held/{id}")
}

/// What a client is told of held change `id` of repository `repo`, held
/// for `why`: `held for review: <why>; id <n>; <where an admin reviews
/// it>` ([`held_path`]).
pub fn held_line(repo: &str, id: i64, why: &str) -> String {
    let why = if why.is_empty() { "its checks" } else { why };
    format!("held for review: {why}; id {id}; {}", held_path(repo, id))
}

/// What a client is told of its upload to repository `repo` that `out`
/// says is held for review ([`pkgpod_engine::Outcome::held`]): its
/// [`held_line`]. None where it was not held.
pub fn held_text(repo: &str, out: &pkgpod_engine::Outcome) -> Option<String> {
    let id = out.held?;
    Some(held_line(repo, id, out.held_why().unwrap_or("")))
}

/// The answer to an upload to repository `repo` held for review:
/// 202 Accepted, [`held_text`] as plain text, the held change's id in
/// [`HELD_HEADER`]. None where `out` was not held.
pub fn held(repo: &str, out: &pkgpod_engine::Outcome) -> Option<Response> {
    let mut r = text(StatusCode::ACCEPTED, held_text(repo, out)?);
    set_held(&mut r, out);
    Some(r)
}

/// Names the held change `out` became in `r`'s [`HELD_HEADER`], where
/// it was held (an answer of a protocol's own shape).
pub fn set_held(r: &mut Response, out: &pkgpod_engine::Outcome) {
    if let Some(id) = out.held {
        r.headers_mut().insert(HELD_HEADER, HeaderValue::from(id));
    }
}

/// A JSON value, compact, as `application/json` (axum's `Json`).
pub fn json(st: StatusCode, v: &Value) -> Response {
    let mut r = Response::new(body::full(serde_json::to_vec(v).expect("a JSON value")));
    *r.status_mut() = st;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r
}

/// A document made anew for each request (an npm packument, a pypi
/// project page, cargo's config of a group or a proxy), `body` of type
/// `ct`, as the answer to a request with headers `h`, a HEAD if `head`:
/// an index ([`Class::Index`]: asked for again each time), with an ETag
/// of the bytes sent. An If-None-Match that names it, weakly too, or
/// `*` is answered with its 304 ([`not_modified`]); else the document,
/// its type and length, a HEAD's without the bytes.
pub fn document(h: &HeaderMap, head: bool, ct: &'static str, body: impl Into<Bytes>) -> Response {
    let body = body.into();
    let etag = format!("\"{}\"", pkgpod_base::Digest::of(&body).hex());
    let fresh = h
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| crate::cache::inm_matches(v, &etag));
    let len = body.len();
    let mut r = Response::new(if head {
        body::empty()
    } else {
        body::full(body)
    });
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    cache::set(h, Class::Index, StatusCode::OK);
    if let Ok(v) = HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, v);
    }
    if fresh { not_modified(r) } else { r }
}

/// The 304 of answer `ok` (its 200 to the same request, which a cache
/// kept): the Cache-Control, ETag and Vary it has (a cache takes a
/// 304's in place of what it kept), its other validators, and no body
/// nor a body's headers ([`cache::not_modified`]).
pub fn not_modified<B>(ok: http::Response<B>) -> Response {
    let mut r = status(StatusCode::NOT_MODIFIED);
    *r.headers_mut() = cache::not_modified(ok.headers());
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body::Body as _;
    use serde_json::json;

    /// A document answers an If-None-Match that names its ETag (weakly
    /// too) or any with a 304 that carries the ETag and Cache-Control
    /// its 200 has, by GET and HEAD, and no body nor a body's headers;
    /// another ETag gets the document again, a HEAD its headers alone.
    #[test]
    fn a_document_s_304_keeps_its_validator() {
        let doc = br#"{"name":"hello","dist-tags":{"latest":"1.0.0"}}"#;
        let ct = "application/json";
        let ask = |head: bool, inm: Option<&str>| {
            let mut h = HeaderMap::new();
            if let Some(v) = inm {
                h.insert(header::IF_NONE_MATCH, HeaderValue::from_str(v).unwrap());
            }
            document(&h, head, ct, doc.to_vec())
        };
        let said = |r: &Response, k: header::HeaderName| {
            r.headers().get(k).map(|v| v.to_str().unwrap().to_string())
        };
        let rt = |f| futures_util::FutureExt::now_or_never(f).expect("ready");
        let ok = ask(false, None);
        assert_eq!(ok.status(), StatusCode::OK);
        let tag = format!("\"{}\"", pkgpod_base::Digest::of(doc).hex());
        let (etag, cc) = (Some(tag.clone()), Some("no-cache".to_string()));
        assert_eq!(
            (said(&ok, header::ETAG), said(&ok, header::CACHE_CONTROL)),
            (etag.clone(), cc.clone())
        );
        assert_eq!(
            rt(body::to_bytes(ok.into_body(), 1 << 10)).unwrap(),
            &doc[..]
        );
        let weak = format!("W/{tag}");
        for head in [false, true] {
            for inm in [tag.as_str(), weak.as_str(), "*", "\"other\", *"] {
                let r = ask(head, Some(inm));
                assert_eq!(
                    (
                        r.status(),
                        said(&r, header::ETAG),
                        said(&r, header::CACHE_CONTROL),
                        said(&r, header::CONTENT_TYPE),
                        said(&r, header::CONTENT_LENGTH),
                        r.body().size_hint().exact(),
                    ),
                    (
                        StatusCode::NOT_MODIFIED,
                        etag.clone(),
                        cc.clone(),
                        None,
                        None,
                        Some(0)
                    ),
                    "HEAD {head}, If-None-Match {inm}"
                );
            }
            let r = ask(head, Some("\"other\""));
            assert_eq!(
                (
                    r.status(),
                    said(&r, header::ETAG),
                    said(&r, header::CACHE_CONTROL),
                    said(&r, header::CONTENT_TYPE),
                    said(&r, header::CONTENT_LENGTH),
                    r.body().size_hint().exact(),
                ),
                (
                    StatusCode::OK,
                    etag.clone(),
                    cc.clone(),
                    Some(ct.to_string()),
                    Some(doc.len().to_string()),
                    Some(if head { 0 } else { doc.len() as u64 })
                ),
                "HEAD {head}, If-None-Match of another"
            );
        }
    }

    #[test]
    fn shapes_as_axum_gave_them() {
        let r = status(StatusCode::NOT_MODIFIED);
        assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
        assert!(r.headers().is_empty());
        assert_eq!(r.body().size_hint().exact(), Some(0));

        let r = text(StatusCode::BAD_REQUEST, "no");
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        assert_eq!(r.headers().len(), 1);
        assert_eq!(r.headers()["content-type"], "text/plain; charset=utf-8");
        let b = futures_util::FutureExt::now_or_never(body::to_bytes(r.into_body(), 10));
        assert_eq!(b.unwrap().unwrap(), "no");

        let r = json(
            StatusCode::NOT_FOUND,
            &json!({"error": "Not found", "n": [1, 2]}),
        );
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert_eq!(r.headers().len(), 1);
        assert_eq!(r.headers()["content-type"], "application/json");
        let b = futures_util::FutureExt::now_or_never(body::to_bytes(r.into_body(), 100));
        assert_eq!(b.unwrap().unwrap(), r#"{"error":"Not found","n":[1,2]}"#);
    }
}
