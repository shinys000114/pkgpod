// SPDX-License-Identifier: AGPL-3.0-only

//! What a request to the API or the console that failed is answered:
//! one JSON envelope,
//! `{"error": ..., "code": ..., "class": ..., "id": ..., "field": ...}`.
//! `error` says what went wrong in a sentence (the server's own
//! failures in fixed words); `code` is a short word a script tells it
//! by; `class` one of [`CLASSES`]; `id` this answer's, which the
//! server's log line of it carries too (a 4xx at info, a 5xx at error,
//! but new bytes refused for a disk too full, `disk_full`, at warn: the
//! disk's state was logged as it came), so that a user who gives the
//! id gives the line; `field` the field of the request at fault, only
//! where there is one.
//!
//! Every [`crate::Error`] is answered so, on the serving listeners too
//! (the server's own answers, as a tree's); what a format answers in its
//! own words is not. On `/api/` paths, an error answer made elsewhere (an
//! extractor's refusal of a body, a query or a content type, the
//! router's 405, a body past its limit) is made one ([`enveloped`]).

use axum::extract::Request;
use axum::http::{HeaderName, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use pkgpod_proto::cache::{self, Class};
use serde_json::{Value, json};

/// The classes of errors: the request's, to fix; its credentials or
/// rights; too many requests; the server's, which may pass (ask again
/// later); and what asking again does not change.
pub const CLASSES: [&str; 5] = ["validation", "auth", "rate", "transient", "permanent"];

/// An answer that is an envelope already ([`answer`]).
#[derive(Clone, Copy)]
struct Enveloped;

/// The class of an error answered with `status` and `code`: a quota's
/// refusal is permanent (asking again does not make room), though a
/// 507.
pub fn class_of_code(status: StatusCode, code: &str) -> &'static str {
    if code == QUOTA_EXCEEDED {
        return "permanent";
    }
    class_of(status)
}

/// The class of an error answered with `status`.
pub fn class_of(status: StatusCode) -> &'static str {
    match status.as_u16() {
        401 | 403 => "auth",
        429 => "rate",
        404 | 409 | 410 | 412 => "permanent",
        s if s >= 500 => "transient",
        _ => "validation",
    }
}

/// The code of new bytes refused, a disk past `disk_refuse_percent`
/// ([`crate::Error::Full`]): the refusal works as it should, so it is
/// logged at warn, not as the server's failure.
pub const DISK_FULL: &str = "disk_full";

/// Lane d (P10b): the code of a call that cannot be undone, made
/// without its confirm id (a 428 with `loss` and `confirm`,
/// [`crate::destroy`]).
pub const CONFIRM_REQUIRED: &str = "confirm_required";

/// Lane d (P10b): the code of what cannot be undone, refused to a
/// caller without the right to it (a 403, [`crate::destroy`]).
pub const DESTROY_REQUIRED: &str = "destroy_required";

/// The code of new bytes refused as they would take a repository past
/// its quota (`quota_refuse`, [`crate::ops::quota`]): a 507 of class
/// permanent, logged at warn as [`DISK_FULL`] is.
pub const QUOTA_EXCEEDED: &str = "quota_exceeded";

/// The code of a right password of a user who signs in in two steps,
/// given where only one is asked (HTTP Basic): a token is.
pub const TOKEN_REQUIRED: &str = "token_required";
/// The code of a second step (an authenticator's or a recovery code)
/// missing or wrong.
pub const SECOND_FACTOR: &str = "second_factor";
/// The code of a right password of a user who must turn two-step
/// sign-in on before signing in so.
pub const SECOND_FACTOR_SETUP: &str = "second_factor_setup";

/// The code of an error answered with `status` that says no more.
pub fn code_of(status: StatusCode) -> &'static str {
    match status.as_u16() {
        401 => "unauthorized",
        403 => "forbidden",
        404 => "not_found",
        405 => "method_not_allowed",
        408 => "timeout",
        409 => "conflict",
        410 => "gone",
        412 => "precondition_failed",
        413 => "too_large",
        415 => "unsupported_media_type",
        429 => "rate_limited",
        503 => "unavailable",
        507 => "storage_full",
        s if s >= 500 => "internal",
        _ => "invalid",
    }
}

/// The envelope answering `status`: `error` told, as `code`, of
/// `field` if there is one; its log line, with its id, says `logged`
/// (the server's failure whole, where `error` is in fixed words).
pub(crate) fn answer(
    status: StatusCode,
    code: &str,
    error: &str,
    field: Option<&str>,
    logged: &str,
) -> Response {
    let id = pkgpod_base::random_hex(6);
    let line = one_line(logged);
    if code == DISK_FULL || code == QUOTA_EXCEEDED {
        tracing::warn!("answered {} {code}, id {id}: {line}", status.as_u16());
    } else if status.is_server_error() {
        tracing::error!("answered {} {code}, id {id}: {line}", status.as_u16());
    } else {
        tracing::info!("answered {} {code}, id {id}: {line}", status.as_u16());
    }
    made(status, code, error, field, &id)
}

/// [`answer`] with the fields of `extra` added to its envelope (a 428's
/// `loss` and `confirm`).
pub(crate) fn answer_with(
    status: StatusCode,
    code: &str,
    error: &str,
    logged: &str,
    extra: serde_json::Value,
) -> Response {
    let id = pkgpod_base::random_hex(6);
    tracing::info!(
        "answered {} {code}, id {id}: {}",
        status.as_u16(),
        one_line(logged)
    );
    let mut body = json!({
        "error": error,
        "code": code,
        "class": class_of_code(status, code),
        "id": id,
    });
    if let (Some(b), serde_json::Value::Object(x)) = (body.as_object_mut(), extra) {
        b.extend(x);
    }
    let mut r = (status, axum::Json(body)).into_response();
    cache::set(r.headers_mut(), Class::Error, status);
    r.extensions_mut().insert(Enveloped);
    r
}

/// [`answer`] for a request shed under load (a 503 past the limit of
/// requests at once, [`crate::ops::limit`]): its line logged at debug,
/// as a flood of them would bury the rest of the log; the limit says
/// how many it shed instead.
pub(crate) fn shed(status: StatusCode, code: &str, error: &str) -> Response {
    let id = pkgpod_base::random_hex(6);
    tracing::debug!("answered {} {code}, id {id}: {error}", status.as_u16());
    made(status, code, error, None, &id)
}

/// The envelope of id `id` ([`answer`]), not logged.
fn made(status: StatusCode, code: &str, error: &str, field: Option<&str>, id: &str) -> Response {
    let mut body = json!({
        "error": error,
        "code": code,
        "class": class_of_code(status, code),
        "id": id,
    });
    if let Some(f) = field {
        body["field"] = json!(f);
    }
    let mut r = (status, axum::Json(body)).into_response();
    cache::set(r.headers_mut(), Class::Error, status);
    r.extensions_mut().insert(Enveloped);
    r
}

/// `s` on one line of the log: its control characters escaped.
fn one_line(s: &str) -> String {
    s.chars()
        .flat_map(|c| {
            let e: Vec<char> = if c.is_control() {
                c.escape_default().collect()
            } else {
                vec![c]
            };
            e
        })
        .collect()
}

/// The most of an error answer made elsewhere that is read for its
/// words.
const MAX_SAID: usize = 64 << 10;

/// The headers of an error answer made elsewhere that its envelope
/// keeps.
const KEPT: [HeaderName; 4] = [
    header::ALLOW,
    header::WWW_AUTHENTICATE,
    header::RETRY_AFTER,
    header::CONNECTION,
];

/// Makes an error answer to an `/api/` path that is not an envelope one
/// ([`answer`]), of its status, its words and the headers it needs
/// ([`KEPT`]).
pub(crate) async fn enveloped(req: Request, next: Next) -> Response {
    let api = req.uri().path().starts_with("/api/");
    let r = next.run(req).await;
    let st = r.status();
    if !api
        || !(st.is_client_error() || st.is_server_error())
        || r.extensions().get::<Enveloped>().is_some()
    {
        return r;
    }
    let (parts, body) = r.into_parts();
    let bytes = axum::body::to_bytes(body, MAX_SAID)
        .await
        .unwrap_or_default();
    let said = said_of(st, &bytes);
    let (code, field) = rejected(st, &said);
    let mut a = answer(st, code, &said, field.as_deref(), &said);
    for name in KEPT {
        for v in parts.headers.get_all(&name) {
            a.headers_mut().append(name.clone(), v.clone());
        }
    }
    a
}

/// The words of an error answer's body `b`: its `error` if it is JSON
/// with one, else its text, else its status's reason.
fn said_of(st: StatusCode, b: &[u8]) -> String {
    if let Some(e) = serde_json::from_slice::<Value>(b)
        .ok()
        .and_then(|v| v["error"].as_str().map(String::from))
    {
        return e;
    }
    let text = String::from_utf8_lossy(b).trim().to_string();
    if text.is_empty() {
        st.canonical_reason().unwrap_or("error").to_lowercase()
    } else {
        text
    }
}

/// The code and the field at fault of an extractor's refusal, said
/// `said`: axum's words, then serde's (`unknown field `x``, `missing
/// field `x``), after the path of the field at fault in a JSON body
/// where serde has one (`settings.x: ...`; an unknown field's path
/// ends with its name, a missing one's is the object's).
fn rejected(st: StatusCode, said: &str) -> (&'static str, Option<String>) {
    const BODY: &str = "Failed to deserialize the JSON body into the target type: ";
    const QUERY: &str = "Failed to deserialize query string: ";
    let (rest, code) = if let Some(r) = said.strip_prefix(BODY) {
        (r, "invalid_value")
    } else if let Some(r) = said.strip_prefix(QUERY) {
        (r, "invalid_query")
    } else if said.starts_with("Failed to parse the request body as JSON") {
        return ("invalid_json", None);
    } else if said.starts_with("Invalid URL") {
        // A path's part that is not what it must be (an id that is no
        // number).
        return ("invalid_path", None);
    } else {
        return (code_of(st), None);
    };
    let (at, why) = match rest.split_once(": ") {
        Some((p, w)) if !p.is_empty() && !p.contains(' ') => (Some(p), w),
        _ => (None, rest),
    };
    for (words, code) in [
        ("unknown field `", "unknown_field"),
        ("missing field `", "missing_field"),
    ] {
        if let Some((name, _)) = why.strip_prefix(words).and_then(|n| n.split_once('`')) {
            let field = match at {
                Some(p) if p == name || p.ends_with(&format!(".{name}")) => p.to_string(),
                Some(p) => format!("{p}.{name}"),
                None => name.to_string(),
            };
            return (code, Some(field));
        }
    }
    (code, at.map(String::from))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::routing::{get, post};
    use tower::ServiceExt;

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Inner {
        role: String,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Req {
        name: String,
        #[serde(default)]
        days: i64,
        #[serde(default)]
        inner: Option<Inner>,
    }

    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct Q {
        n: i64,
    }

    async fn ask(method: &str, uri: &str, ct: Option<&str>, body: &str) -> (u16, Value, String) {
        let app = Router::new()
            .route(
                "/api/v1/x",
                post(|axum::Json(_): axum::Json<Req>| async { "ok" }),
            )
            .route(
                "/api/v1/q",
                get(|axum::extract::Query(_): axum::extract::Query<Q>| async { "ok" }),
            )
            .route(
                "/other",
                post(|axum::Json(_): axum::Json<Req>| async { "ok" }),
            )
            .layer(axum::middleware::from_fn(enveloped));
        let mut b = axum::http::Request::builder().method(method).uri(uri);
        if let Some(ct) = ct {
            b = b.header(header::CONTENT_TYPE, ct);
        }
        let r = app
            .oneshot(b.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let st = r.status().as_u16();
        let allow = r
            .headers()
            .get(header::ALLOW)
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default();
        let cc = r
            .headers()
            .get(header::CACHE_CONTROL)
            .map(|v| v.to_str().unwrap().to_string());
        let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
        let v = serde_json::from_slice(&b).unwrap_or(Value::Null);
        if !v.is_null() {
            assert_eq!(cc.as_deref(), Some("no-cache"), "{v}");
        }
        (st, v, allow)
    }

    /// An extractor's refusal on an `/api/` path is an envelope: of its
    /// status, a code by what was refused and the field at fault where
    /// serde names one; the router's 405 keeps its Allow. Elsewhere (the
    /// console's forms) it is as axum made it.
    #[tokio::test]
    async fn errors_extractor_refusals_are_envelopes() {
        let json = Some("application/json");
        for (uri, ct, body, want) in [
            (
                "/api/v1/x",
                json,
                r#"{"name": "a", "visibility": "public"}"#,
                (422, "unknown_field", Some("visibility")),
            ),
            (
                "/api/v1/x",
                json,
                r#"{}"#,
                (422, "missing_field", Some("name")),
            ),
            (
                "/api/v1/x",
                json,
                r#"{"name": "a", "days": "many"}"#,
                (422, "invalid_value", Some("days")),
            ),
            (
                "/api/v1/x",
                json,
                r#"{"name": "a", "inner": {"role": "x", "extra": 1}}"#,
                (422, "unknown_field", Some("inner.extra")),
            ),
            (
                "/api/v1/x",
                json,
                r#"{"name": "#,
                (400, "invalid_json", None),
            ),
            (
                "/api/v1/x",
                None,
                r#"{"name": "a"}"#,
                (415, "unsupported_media_type", None),
            ),
        ] {
            let (st, v, _) = ask("POST", uri, ct, body).await;
            assert_eq!(
                (st, v["code"].as_str().unwrap(), v["field"].as_str()),
                want,
                "{body}: {v}"
            );
            assert_eq!(v["class"], "validation", "{v}");
            assert_eq!(v["id"].as_str().unwrap().len(), 12, "{v}");
            assert!(v["error"].as_str().is_some_and(|e| !e.is_empty()), "{v}");
        }
        let (st, v, _) = ask(
            "POST",
            "/api/v1/x",
            json,
            r#"{"name": "a", "visibility": 1}"#,
        )
        .await;
        assert_eq!(st, 422);
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .contains("unknown field `visibility`"),
            "{v}"
        );
        let (st, v, _) = ask("GET", "/api/v1/q?n=x", None, "").await;
        assert_eq!(
            (st, v["code"].as_str()),
            (400, Some("invalid_query")),
            "{v}"
        );
        let (st, v, _) = ask("GET", "/api/v1/q?n=1&m=2", None, "").await;
        assert_eq!(st, 200, "{v}");
        let (st, v, allow) = ask("DELETE", "/api/v1/x", None, "").await;
        assert_eq!(
            (st, v["code"].as_str(), v["class"].as_str(), allow.as_str()),
            (405, Some("method_not_allowed"), Some("validation"), "POST")
        );
        let (st, v, _) = ask("POST", "/other", json, "{}").await;
        assert_eq!((st, v), (422, Value::Null));
    }

    /// Each status's class and code where nothing says more.
    #[test]
    fn errors_classes_and_codes_follow_the_status() {
        for (st, class, code) in [
            (400, "validation", "invalid"),
            (401, "auth", "unauthorized"),
            (403, "auth", "forbidden"),
            (404, "permanent", "not_found"),
            (405, "validation", "method_not_allowed"),
            (408, "validation", "timeout"),
            (409, "permanent", "conflict"),
            (412, "permanent", "precondition_failed"),
            (413, "validation", "too_large"),
            (415, "validation", "unsupported_media_type"),
            (422, "validation", "invalid"),
            (429, "rate", "rate_limited"),
            (500, "transient", "internal"),
            (502, "transient", "internal"),
            (503, "transient", "unavailable"),
            (507, "transient", "storage_full"),
        ] {
            let st = StatusCode::from_u16(st).unwrap();
            assert_eq!((class_of(st), code_of(st)), (class, code), "{st}");
            assert!(CLASSES.contains(&class_of(st)));
        }
        assert_eq!(one_line("a\nb\tc `d`"), "a\\nb\\tc `d`");
    }
}
