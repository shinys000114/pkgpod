// SPDX-License-Identifier: AGPL-3.0-only

//! How long an answer may be kept. Every answer's Cache-Control comes
//! from what kind of answer it is, its [`Class`], picked where the
//! answer is made, the same for every format ([`set`]); a 304 carries
//! the Cache-Control, ETag and Vary its 200 would have, and nothing of
//! a body ([`not_modified`]). The server then keeps an answer that is
//! not the same to every caller out of shared caches (its serving
//! module's `private()`, with `Vary: Authorization`).

use http::{HeaderMap, HeaderValue, StatusCode, header};

/// What an answer is, for caching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// A stored version's file at a name (a tarball, a gem, a chart, a
    /// tree file of a hosted repository): a replace, a removal and a new
    /// upload, or a rollback puts other content at the name, so it is
    /// revalidated.
    Stored,
    /// Named by its content, as its format's rule says (apt's by-hash
    /// files, rpm's `<sha256>-*` repodata): the name never holds other
    /// content, so it is kept a year and never revalidated.
    Content,
    /// Made per request (packuments, tags lists, index lines, an index
    /// page, a listing): revalidated, by an ETag where it has one.
    Index,
    /// A file of a tree no version holds (a mirror's received tree),
    /// kept as its format's rows say for its path.
    Tree(&'static str),
    /// A proxy's copy of its upstream's: metadata revalidated (it
    /// changes upstream), files kept as `file` says (the proxy's format's
    /// rows, by the file's name).
    Upstream { meta: bool, file: &'static str },
    /// How to use an address, as text: revalidated.
    Note,
    /// The answer to a write or another request that does something.
    Answer,
    /// About the caller (who am I, a token given back): kept by no
    /// cache.
    Personal,
    /// A refusal or a failure.
    Error,
}

/// Kept for a year and never revalidated.
pub const IMMUTABLE: &str = "public, max-age=31536000, immutable";

/// The Cache-Control of an answer of class `c` with `status`. Errors are
/// revalidated, whatever answer they stand in for, except a file lost
/// from the store (`lost`), which no cache keeps, nor what is personal.
pub fn cache_control(c: Class, status: u16, lost: bool) -> &'static str {
    if c == Class::Personal || lost {
        return "no-store";
    }
    if status >= 400 {
        return "no-cache";
    }
    match c {
        Class::Content => IMMUTABLE,
        Class::Tree(rule) => rule,
        Class::Upstream { meta: false, file } => file,
        Class::Stored
        | Class::Index
        | Class::Upstream { meta: true, .. }
        | Class::Note
        | Class::Answer
        | Class::Error => "no-cache",
        Class::Personal => "no-store",
    }
}

/// Puts the Cache-Control of an answer of class `c` with `status` in
/// its headers `h` ([`cache_control`]), in place of any there.
pub fn set(h: &mut HeaderMap, c: Class, status: StatusCode) {
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control(c, status.as_u16(), false)),
    );
}

/// Puts `no-store` in headers `h`: the answer for a file its tree names
/// but the store has lost (a disk missing, a damaged store), which is
/// not an answer to keep.
pub fn lost(h: &mut HeaderMap) {
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control(Class::Error, 500, true)),
    );
}

/// The headers of a 304 answering a request whose 200 would have the
/// headers `ok`: its Cache-Control, ETag and Vary (a cache takes a
/// 304's in place of what it kept), Last-Modified, Expires and
/// Content-Location where it has them (RFC 9110, 15.4.5), and nothing
/// of a body (no Content-Type, Content-Length or Content-Encoding).
pub fn not_modified(ok: &HeaderMap) -> HeaderMap {
    let mut h = HeaderMap::new();
    for name in [
        header::CACHE_CONTROL,
        header::ETAG,
        header::VARY,
        header::LAST_MODIFIED,
        header::EXPIRES,
        header::CONTENT_LOCATION,
    ] {
        for v in ok.get_all(&name) {
            h.append(name.clone(), v.clone());
        }
    }
    h
}

/// Whether an If-None-Match value names `etag` (quoted), compared
/// weakly as RFC 9110 has it for If-None-Match: a cache in front that
/// compresses an answer marks its ETag weak (`W/"..."`) and asks with
/// that.
pub fn inm_matches(inm: &str, etag: &str) -> bool {
    fn weak(t: &str) -> &str {
        t.strip_prefix("W/").unwrap_or(t)
    }
    inm.split(',')
        .map(str::trim)
        .any(|t| t == "*" || weak(t) == weak(etag))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each class's Cache-Control, on a 200 and a 304, and on an error.
    #[test]
    fn cache_class_headers() {
        let up = |meta| Class::Upstream {
            meta,
            file: "public, max-age=3600",
        };
        for (c, want) in [
            (Class::Stored, "no-cache"),
            (Class::Content, IMMUTABLE),
            (Class::Index, "no-cache"),
            (Class::Tree("public, max-age=300"), "public, max-age=300"),
            (up(true), "no-cache"),
            (up(false), "public, max-age=3600"),
            (Class::Note, "no-cache"),
            (Class::Answer, "no-cache"),
            (Class::Personal, "no-store"),
            (Class::Error, "no-cache"),
        ] {
            for st in [200, 201, 304] {
                assert_eq!(cache_control(c, st, false), want, "{c:?} {st}");
            }
            // An error is revalidated, whatever it stands in for; what
            // is about the caller is never kept, nor a lost file.
            let err = if c == Class::Personal {
                "no-store"
            } else {
                "no-cache"
            };
            for st in [400, 404, 500] {
                assert_eq!(cache_control(c, st, false), err, "{c:?} {st}");
                assert_eq!(cache_control(c, st, true), "no-store", "{c:?} {st}");
            }
        }
        let mut h = HeaderMap::new();
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("x"));
        set(&mut h, Class::Content, StatusCode::OK);
        assert_eq!(h[header::CACHE_CONTROL], IMMUTABLE);
        set(&mut h, Class::Content, StatusCode::NOT_FOUND);
        assert_eq!(h[header::CACHE_CONTROL], "no-cache");
        lost(&mut h);
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
    }

    /// A 304's headers are the 200's validators and cache headers, every
    /// Vary line of them, and none of a body's.
    #[test]
    fn cache_class_304_keeps_validators_only() {
        let mut ok = HeaderMap::new();
        for (k, v) in [
            (header::CONTENT_TYPE, "application/json"),
            (header::CONTENT_LENGTH, "12"),
            (header::CONTENT_ENCODING, "gzip"),
            (header::CACHE_CONTROL, "no-cache"),
            (header::ETAG, "\"abc\""),
            (header::LAST_MODIFIED, "Thu, 01 Jan 2026 00:00:00 GMT"),
            (header::CONTENT_SECURITY_POLICY, "sandbox"),
        ] {
            ok.insert(k, HeaderValue::from_static(v));
        }
        ok.append(header::VARY, HeaderValue::from_static("Accept"));
        ok.append(header::VARY, HeaderValue::from_static("Authorization"));
        let h = not_modified(&ok);
        let mut names: Vec<&str> = h.keys().map(|k| k.as_str()).collect();
        names.sort();
        assert_eq!(names, ["cache-control", "etag", "last-modified", "vary"]);
        assert_eq!(h[header::CACHE_CONTROL], "no-cache");
        assert_eq!(h[header::ETAG], "\"abc\"");
        let vary: Vec<_> = h.get_all(header::VARY).iter().collect();
        assert_eq!(vary, ["Accept", "Authorization"]);
    }

    #[test]
    fn if_none_match_is_compared_weakly() {
        let e = "\"abc\"";
        // Weak or strong on either side, any of a list, `*`.
        for inm in [
            "\"abc\"",
            "W/\"abc\"",
            "\"x\",\"abc\"",
            " \"x\" , W/\"abc\" ",
            "*",
            " * ",
        ] {
            assert!(inm_matches(inm, e), "{inm}");
        }
        assert!(inm_matches("\"abc\"", "W/\"abc\""));
        // W/ is cased; an unquoted tag is not the quoted one.
        for inm in [
            "\"abcd\"",
            "W/\"x\"",
            "\"x\", \"y\"",
            "w/\"abc\"",
            "abc",
            "",
        ] {
            assert!(!inm_matches(inm, e), "{inm}");
        }
    }
}
