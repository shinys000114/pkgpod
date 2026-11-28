// SPDX-License-Identifier: AGPL-3.0-only

//! PyPI serving beside the served tree: twine's upload (the legacy
//! upload API), the simple index's HTML or JSON form by `Accept`
//! (PEP 691), and redirects to normalized project names (PEP 503).
//!
//! The server serves the tree itself, checks who may upload, and hands
//! these requests here; what they need of it comes through
//! pkgpod-proto's [`Host`].

use std::sync::Arc;

use http::{HeaderValue, StatusCode, header};
use pkgpod_engine::tree::{Entry, Tree};
use pkgpod_engine::{RepoInfo, Upload};
use pkgpod_proto::Caller;
use pkgpod_proto::body::{self, Request, Response};
use pkgpod_proto::host::Host;
use pkgpod_proto::reply::{self, text};
use serde_json::json;

/// A project page asked for by a name not normalized: there.
pub fn redirect(rel: &[String], raw_path: &str) -> Option<Response> {
    if rel.len() != 2 || rel[0] != "simple" {
        return None;
    }
    let norm = crate::normalize(&rel[1]);
    if norm == rel[1] || norm.is_empty() {
        return None;
    }
    let base = raw_path.trim_end_matches('/');
    let cut = base.rfind('/').map_or(0, |i| i + 1);
    let to = format!("{}{norm}/", &base[..cut]);
    Some(match HeaderValue::try_from(to) {
        Ok(location) => {
            let mut r = reply::status(StatusCode::PERMANENT_REDIRECT);
            r.headers_mut().insert(header::LOCATION, location);
            r
        }
        Err(e) => text(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    })
}

/// A q-value (RFC 9110, 12.4.2: 0 to 1, at most three decimals) in
/// thousandths; None for any other text (`2`, `.5`, `1e0`, `inf`).
fn qvalue(s: &str) -> Option<u16> {
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let frac = frac
        .bytes()
        .chain(std::iter::repeat(b'0'))
        .take(3)
        .fold(0, |n, b| n * 10 + u16::from(b - b'0'));
    match int {
        "0" => Some(frac),
        "1" if frac == 0 => Some(1000),
        _ => None,
    }
}

/// How `accept` weighs `ty` (RFC 9110, 12.5.1): the q-value, in
/// thousandths, of the most specific range that matches it, and how
/// closely that range does (2 `ty` itself, 1 its `type/*`, 0 `*/*`; of
/// two as close, the higher q); None when none does. Types and the `q`
/// are case-insensitive. A range whose q-value is not one is left out:
/// what the client meant by it is not known, and reading it as q=0
/// would make it refuse what it never refused.
fn weight(accept: &str, ty: &str) -> Option<(u16, u8)> {
    let (ty_type, ty_sub) = ty.split_once('/')?;
    let mut best = None;
    for part in accept.split(',') {
        let mut it = part.split(';');
        let Some((t, sub)) = it.next().and_then(|r| r.trim().split_once('/')) else {
            continue;
        };
        let close = if t == "*" && sub == "*" {
            0
        } else if !t.eq_ignore_ascii_case(ty_type) {
            continue;
        } else if sub == "*" {
            1
        } else if sub.eq_ignore_ascii_case(ty_sub) {
            2
        } else {
            continue;
        };
        let q = it.find_map(|p| {
            let (k, v) = p.split_once('=')?;
            k.trim().eq_ignore_ascii_case("q").then(|| v.trim())
        });
        let Some(q) = q.map_or(Some(1000), qvalue) else {
            continue;
        };
        best = best.max(Some((close, q)));
    }
    best.map(|(close, q)| (q, close))
}

/// Whether `accept` asks for a simple index page's JSON form (PEP 691)
/// rather than its HTML. Each form weighs what the range closest to it
/// gives (see [`weight`]). The HTML is sent as text/html; its PEP 691
/// name weighs it too where the client names that (itself or by
/// `application/*`), not by `*/*`, which gives text/html as much. JSON
/// when its q-value is above 0 and above the HTML's, or as high by a
/// range as close; a tie through `*/*` alone, as no Accept is (PEP
/// 691), is HTML, the form every simple-index client reads. The hosted
/// pages, a group's project list and a proxy's project page all choose
/// by it.
pub fn wants_json(accept: &str) -> bool {
    let Some(json) = weight(accept, crate::JSON_TYPE) else {
        return false;
    };
    let named = weight(accept, "application/vnd.pypi.simple.v1+html").filter(|&(_, c)| c > 0);
    let html = weight(accept, "text/html").max(named);
    json.0 > 0 && html.is_none_or(|h| json > h || (json == h && json.1 > 0))
}

/// A directory of the simple index: its page, JSON or HTML as asked.
pub async fn index_page(
    r: &RepoInfo,
    t: &Tree,
    accept: Option<String>,
    head: bool,
) -> Option<Response> {
    let accept = accept.unwrap_or_default();
    let (name, ty) = if wants_json(&accept) {
        ("index.json", crate::JSON_TYPE)
    } else {
        ("index.html", "text/html; charset=utf-8")
    };
    let Some(Entry::Blob { sha256, size, .. }) = t.get(name) else {
        return None;
    };
    let body = if head {
        body::empty()
    } else {
        body::full(tokio::fs::read(r.store().path(sha256)).await.ok()?)
    };
    let mut resp = Response::new(body);
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ty));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(*size));
    // A new upload shows at once; the ETag makes revalidating cheap.
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert(header::VARY, HeaderValue::from_static("Accept"));
    if let Ok(v) = HeaderValue::from_str(&format!("\"{}\"", sha256.hex())) {
        h.insert(header::ETAG, v);
    }
    Some(resp)
}

/// twine's upload: a form with `:action=file_upload` and the file as
/// `content`; the metadata fields are not trusted (the file's own are
/// read), `sha256_digest` is checked when sent.
pub async fn upload(app: Arc<dyn Host>, repo: RepoInfo, caller: Caller, req: Request) -> Response {
    let form = pkgpod_proto::form::Form::of(req, pkgpod_proto::body::MAX_UPLOAD);
    let mut m = match form {
        Ok(m) => m,
        Err(e) => return text(StatusCode::BAD_REQUEST, format!("not a form upload: {e}")),
    };
    let (mut action, mut sha_sent, mut file) = (String::new(), None::<String>, None::<Upload>);
    loop {
        let field = match m.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => return text(StatusCode::BAD_REQUEST, e.to_string()),
        };
        match field.name().unwrap_or("") {
            ":action" => match field.capped(pkgpod_proto::form::MAX_FIELD).await {
                Ok(b) => action = String::from_utf8_lossy(&b).into_owned(),
                Err(e) => return text(StatusCode::BAD_REQUEST, e),
            },
            "sha256_digest" => match field.capped(pkgpod_proto::form::MAX_FIELD).await {
                Ok(b) => sha_sent = Some(String::from_utf8_lossy(&b).trim().to_lowercase()),
                Err(e) => return text(StatusCode::BAD_REQUEST, e),
            },
            "content" => {
                let filename = field.file_name().map(String::from);
                let stored = app.store_body(
                    repo.store(),
                    field.into_body(),
                    pkgpod_proto::body::MAX_UPLOAD,
                );
                match stored.await {
                    Ok((sha256, size)) => {
                        file = Some(Upload {
                            sha256,
                            size,
                            filename,
                        })
                    }
                    Err(e) => return text(StatusCode::BAD_REQUEST, e),
                }
            }
            // The rest (metadata, gpg_signature) is read from the file
            // or not kept.
            _ => {}
        }
    }
    if action != "file_upload" {
        return text(
            StatusCode::BAD_REQUEST,
            format!("{action:?}: only file_upload is done here"),
        );
    }
    let Some(up) = file else {
        return text(
            StatusCode::BAD_REQUEST,
            "no content: the file goes in the field content",
        );
    };
    if let Some(s) = sha_sent
        && !s.is_empty()
        && s != up.sha256.hex()
    {
        return text(
            StatusCode::BAD_REQUEST,
            "sha256_digest does not match the file",
        );
    }
    let (app2, name, actor) = (app.clone(), repo.name.clone(), caller.name().to_string());
    let res =
        tokio::task::spawn_blocking(move || app2.engine().upload(&name, &up, &json!({}), &actor))
            .await;
    match res {
        Ok(Ok(out)) => {
            app.audit(caller.name(), "upload", &repo.name, &out.summary);
            text(StatusCode::OK, out.summary)
        }
        // twine --skip-existing looks for "already exists".
        Ok(Err(pkgpod_engine::Error::Conflict(m))) => text(StatusCode::BAD_REQUEST, m),
        Ok(Err(e)) => text(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => text(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept() {
        let pip = "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01";
        assert_eq!(weight(pip, crate::JSON_TYPE), Some((1000, 2)));
        assert_eq!(weight(pip, "text/html"), Some((10, 2)));
        assert_eq!(weight("text/html", crate::JSON_TYPE), None);
        assert_eq!(weight("*/*", "text/html"), Some((1000, 0)));
        assert_eq!(
            weight("text/*;q=0.3, */*;q=0.9", "text/html"),
            Some((300, 1))
        );
        for (q, want) in [
            ("0", Some(0)),
            ("0.", Some(0)),
            ("0.5", Some(500)),
            ("0.001", Some(1)),
            ("1", Some(1000)),
            ("1.000", Some(1000)),
            ("1.001", None),
            ("0.0001", None),
            ("2", None),
            (".5", None),
            ("+0.5", None),
            ("00.5", None),
            ("1e0", None),
            ("inf", None),
            ("", None),
        ] {
            assert_eq!(qvalue(q), want, "{q:?}");
        }
        // JSON refused (q=0) or weighed below HTML is HTML.
        for a in [
            "",
            "text/html",
            "*/*",
            "application/vnd.pypi.simple.v1+json;q=0, text/html",
            "application/vnd.pypi.simple.v1+json; q=0",
            "application/vnd.pypi.simple.v1+json; q=0.5, text/html",
            "application/vnd.pypi.simple.v1+json; q=0.2, */*; q=0.5",
        ] {
            assert!(!wants_json(a), "{a}");
        }
        for a in [
            crate::JSON_TYPE,
            pip,
            "text/html; q=0.5, application/vnd.pypi.simple.v1+json",
        ] {
            assert!(wants_json(a), "{a}");
        }
    }

    /// Accept is read as RFC 9110 has it: types and the `q` are
    /// case-insensitive, `text/*` and `*/*` weigh text/html, `*/*` and
    /// `application/*` weigh JSON too, and a range whose q-value is not
    /// one (0 to 1, at most three decimals) is left out. A tie through
    /// `*/*` alone, as no Accept is (PEP 691), is HTML; the Accept
    /// values the replay corpus sends keep the answer they had.
    #[test]
    fn pypi_accept_is_read_as_rfc_9110_says() {
        let rows: &[(&str, bool)] = &[
            // Types and q are case-insensitive.
            ("Application/VND.PyPI.Simple.V1+JSON", true),
            ("application/vnd.pypi.simple.v1+json; Q=0, text/html", false),
            (
                "TEXT/HTML, application/vnd.pypi.simple.v1+json; q=0.5",
                false,
            ),
            (
                "text/html; q=0.5, APPLICATION/vnd.pypi.simple.v1+json",
                true,
            ),
            // text/* is text/html's; application/* and */* are JSON's too.
            ("application/vnd.pypi.simple.v1+json; q=0.5, text/*", false),
            (
                "text/*; q=0.2, application/vnd.pypi.simple.v1+json; q=0.5",
                true,
            ),
            ("text/*", false),
            ("application/*", true),
            ("application/*, text/html", false),
            ("text/html; q=0, */*", true),
            ("text/html; q=0.1, */*", true),
            ("application/vnd.pypi.simple.v1+json; q=0, */*", false),
            ("application/vnd.pypi.simple.v1+json; q=0.5, */*", false),
            (
                "application/vnd.pypi.simple.v1+json; q=0.5, */*; q=0.5",
                true,
            ),
            ("text/html; q=0.5, */*; q=0.5", false),
            (
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                false,
            ),
            // A q-value out of the grammar leaves its range out.
            (
                "application/vnd.pypi.simple.v1+json; q=2, text/html; q=0.5",
                false,
            ),
            (
                "application/vnd.pypi.simple.v1+json; q=inf, text/html; q=0.5",
                false,
            ),
            (
                "application/vnd.pypi.simple.v1+json; q=1e0, text/html; q=0.5",
                false,
            ),
            (
                "application/vnd.pypi.simple.v1+json; q=+0.5, text/html; q=0.1",
                false,
            ),
            (
                "application/vnd.pypi.simple.v1+json; q=.5, text/html; q=0.1",
                false,
            ),
            ("application/vnd.pypi.simple.v1+json; q=1.5", false),
            (
                "application/vnd.pypi.simple.v1+json; q=0.0005, text/html; q=0.0001",
                false,
            ),
            (
                "text/html; q=0.0001, application/vnd.pypi.simple.v1+json; q=0.001",
                true,
            ),
            // Left out, not refused: */* still weighs JSON.
            (
                "application/vnd.pypi.simple.v1+json; q=5, text/html; q=0.1, */*; q=0.5",
                true,
            ),
            // In the grammar: 1.000, "0." and spaces around a part.
            (
                "application/vnd.pypi.simple.v1+json; q=1.000, text/html; q=0.999",
                true,
            ),
            (
                "application/vnd.pypi.simple.v1+json; q=0., text/html",
                false,
            ),
            (
                " application/vnd.pypi.simple.v1+json ; q=0.5 , text/html;q=0.6 ",
                false,
            ),
            // What the replay corpus sends to pypi pages, as today.
            ("", false),
            ("*/*", false),
            ("application/json", false),
            ("text/html", false),
            ("text/plain; q=0", false),
            ("application/vnd.pypi.simple.v1+html", false),
            ("application/vnd.npm.install-v1+json", false),
            ("application/vnd.oci.image.index.v1+json", false),
            ("application/vnd.oci.image.manifest.v1+json", false),
            ("application/vnd.pypi.simple.v1+json; q=0, text/html", false),
            (crate::JSON_TYPE, true),
            (
                "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01",
                true,
            ),
        ];
        let wrong: Vec<_> = rows
            .iter()
            .filter(|(a, want)| wants_json(a) != *want)
            .map(|(a, want)| format!("{a:?}: JSON {want} expected"))
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn redirects() {
        let rel = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(redirect(&rel(&["simple", "foo-bar"]), "/r/simple/foo-bar/").is_none());
        let r = redirect(&rel(&["simple", "Foo_Bar"]), "/r/simple/Foo_Bar/").unwrap();
        assert_eq!(r.headers()["location"], "/r/simple/foo-bar/");
        assert!(redirect(&rel(&["files", "Foo"]), "/r/files/Foo").is_none());
    }
}
