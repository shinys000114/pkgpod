// SPDX-License-Identifier: AGPL-3.0-only
use super::{App, Router, get};
use axum::http::header;
use axum::{
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};

struct Asset {
    url: &'static str,
    raw: &'static [u8],
    gzip: &'static [u8],
    br: &'static [u8],
}
include!(concat!(env!("OUT_DIR"), "/assets.rs"));

// Explicit qualities take precedence over wildcards, including q=0.
fn negotiate(value: &str) -> Option<&'static str> {
    let mut qualities = [None; 4];
    for field in value.split(',') {
        let mut pieces = field.trim().split(';');
        let Some(i) = ["br", "gzip", "identity", "*"]
            .iter()
            .position(|k| k.eq_ignore_ascii_case(pieces.clone().next().unwrap().trim()))
        else {
            continue;
        };
        let q = pieces.nth(1).map_or(1.0, |p| {
            p.trim()
                .strip_prefix("q=")
                .and_then(|v| v.parse::<f32>().ok())
                .filter(|q| (0.0..=1.0).contains(q))
                .unwrap_or(0.0)
        });
        qualities[i] = Some(q);
    }
    let [br, gzip, identity, wildcard] = qualities;
    let mut best = None;
    let mut max = 0.0;
    for (name, q) in [
        ("br", br.or(wildcard)),
        ("gzip", gzip.or(wildcard)),
        ("identity", identity),
    ] {
        if q.unwrap_or(0.0) > max {
            max = q.unwrap();
            best = Some(name);
        }
    }
    best.or_else(|| (identity != Some(0.0) && wildcard != Some(0.0)).then_some("identity"))
}

impl Asset {
    fn response(&'static self, headers: HeaderMap) -> Response {
        let accepted = headers
            .get_all(header::ACCEPT_ENCODING)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>()
            .join(",");
        let Some(encoding) = negotiate(&accepted) else {
            return StatusCode::NOT_ACCEPTABLE.into_response();
        };
        let body = match encoding {
            "br" => self.br,
            "gzip" => self.gzip,
            _ => self.raw,
        };
        let mime = if self.url.ends_with(".css") {
            "text/css; charset=utf-8"
        } else if self.url.ends_with(".txt") {
            "text/plain; charset=utf-8"
        } else {
            "text/javascript; charset=utf-8"
        };
        let mut response = (
            [
                (header::CONTENT_TYPE, mime),
                (header::VARY, "Accept-Encoding"),
                (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
            ],
            body,
        )
            .into_response();
        if encoding != "identity" {
            response.headers_mut().insert(
                header::CONTENT_ENCODING,
                axum::http::HeaderValue::from_static(encoding),
            );
        }
        response.extensions_mut().insert(super::Immutable);
        response
    }
}

pub(super) fn router() -> Router<App> {
    WEB_ASSETS.iter().fold(Router::new(), |router, item| {
        router.route(
            item.url,
            get(move |headers: HeaderMap| async move { item.response(headers) }),
        )
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn encodings() {
        for (input, expected) in [
            ("", Some("identity")),
            ("br, gzip", Some("br")),
            ("gzip, br;q=0", Some("gzip")),
            ("*;q=0", None),
            ("br;q=0, *;q=0.2", Some("gzip")),
            ("identity, gzip;q=0.5", Some("identity")),
        ] {
            assert_eq!(super::negotiate(input), expected);
        }
    }
}
