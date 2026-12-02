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

/// A project page asked for by a name not normalized: there, the name
/// encoded as a path segment is (a '?' or '#' in it does not cut the
/// path). At a hosted repository and at a proxy alike.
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
    let to = format!(
        "{}{}/",
        &base[..cut],
        pkgpod_base::percent::percent_encode(&norm)
    );
    Some(match HeaderValue::try_from(to) {
        Ok(location) => {
            let mut r = reply::status(StatusCode::PERMANENT_REDIRECT);
            r.headers_mut().insert(header::LOCATION, location);
            r
        }
        Err(_) => {
            let f = pkgpod_proto::Failed::default();
            text(f.status(), f.to_string())
        }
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

/// PEP 691's name of the HTML form, and its `latest` names: the forms
/// of the version served, which is v1.
const V1_HTML: &str = "application/vnd.pypi.simple.v1+html";
const LATEST_JSON: &str = "application/vnd.pypi.simple.latest+json";
const LATEST_HTML: &str = "application/vnd.pypi.simple.latest+html";

/// Whether `s` is a token (RFC 9110, 5.6.2).
fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// `s` cut at each `sep` outside a quoted string (RFC 9110, 5.6.4: a
/// backslash in one escapes the next character). A quote not closed
/// runs to the end, in the last part.
fn split_unquoted(s: &str, sep: u8) -> Vec<&str> {
    let b = s.as_bytes();
    let (mut parts, mut start, mut quoted, mut i) = (Vec::new(), 0, false, 0);
    while i < b.len() {
        match b[i] {
            b'\\' if quoted => i += 1,
            b'"' => quoted = !quoted,
            c if c == sep && !quoted => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

/// A parameter's value (RFC 9110, 5.6.6): a token, or a quoted string
/// read (5.6.4); None for anything else.
fn param_value(v: &str) -> Option<String> {
    if is_token(v) {
        return Some(v.to_string());
    }
    let mut it = v.strip_prefix('"')?.strip_suffix('"')?.chars();
    let mut out = String::new();
    while let Some(c) = it.next() {
        match c {
            '\\' => out.push(it.next()?),
            '"' => return None,
            c => out.push(c),
        }
    }
    Some(out)
}

/// A media range of an Accept field: its type and subtype, its
/// parameters (names lowercased) and its q-value in thousandths. The
/// range and its q are read as RFC 9110 has them (12.5.1, 12.4.2), but
/// not what follows the q: RFC 9110 has no accept-ext and reads a q as
/// a weight wherever it is, while here the parameters after the first q
/// are RFC 7231's accept-ext, ignored (see [`Range::parse`]).
struct Range<'a> {
    ty: &'a str,
    sub: &'a str,
    params: Vec<(String, String)>,
    q: u16,
}

impl<'a> Range<'a> {
    /// One element of an Accept list; None when it is out of the
    /// grammar (no `type/subtype` of tokens, a parameter that is no
    /// `name=value` without spaces around the `=`, a quote not closed,
    /// a q-value that is not one): what the client meant by it is not
    /// known, and reading it as q=0 would make it refuse what it never
    /// refused. The parameters after the first q are RFC 7231's
    /// accept-ext, not the range's: a later q is not read, and none of
    /// them decides whether the range applies or how specific it is;
    /// each must still be a `name=value`, its value a token or a quoted
    /// string closed, or the range is out of the grammar.
    fn parse(el: &'a str) -> Option<Range<'a>> {
        let ows: &[char] = &[' ', '\t'];
        let mut parts = split_unquoted(el, b';').into_iter();
        let (ty, sub) = parts.next()?.trim_matches(ows).split_once('/')?;
        if !is_token(ty) || !is_token(sub) || (ty == "*" && sub != "*") {
            return None;
        }
        let (mut params, mut q) = (Vec::new(), None);
        for p in parts {
            let p = p.trim_matches(ows);
            if p.is_empty() {
                continue;
            }
            let (k, v) = p.split_once('=')?;
            if !is_token(k) {
                return None;
            }
            if q.is_some() {
                param_value(v)?;
            } else if k.eq_ignore_ascii_case("q") {
                q = Some(qvalue(v)?);
            } else {
                params.push((k.to_ascii_lowercase(), param_value(v)?));
            }
        }
        Some(Range {
            ty,
            sub,
            params,
            q: q.unwrap_or(1000),
        })
    }

    /// How closely the range names `ty` (2 `ty` itself, 1 its
    /// `type/*`, 0 `*/*`; types are case-insensitive), if it applies to
    /// a form of that type: the form has each of its parameters. Every
    /// form is UTF-8 and has no other parameter: a range's charset=utf-8
    /// (in any case) applies to each form, any other parameter to none.
    fn names(&self, ty: &str) -> Option<u8> {
        let (t, sub) = ty.split_once('/')?;
        let close = if self.ty == "*" {
            0
        } else if !self.ty.eq_ignore_ascii_case(t) {
            return None;
        } else if self.sub == "*" {
            1
        } else if self.sub.eq_ignore_ascii_case(sub) {
            2
        } else {
            return None;
        };
        self.params
            .iter()
            .all(|(k, v)| k == "charset" && v.eq_ignore_ascii_case("utf-8"))
            .then_some(close)
    }
}

/// How `accept` weighs a form named `names` (RFC 9110, 12.5.1): the
/// q-value, in thousandths, of the most specific range that applies to
/// it, and how closely that range names it (see [`Range::names`]). Of
/// two ranges, the more specific is the one that names the form more
/// closely, then the one with more parameters; of two as specific, the
/// higher q. None when no range applies. The list is cut at commas
/// outside quoted strings; an element out of the grammar is left out.
fn weight(accept: &str, names: &[&str]) -> Option<(u16, u8)> {
    split_unquoted(accept, b',')
        .into_iter()
        .filter_map(Range::parse)
        .filter_map(|r| {
            let close = names.iter().filter_map(|n| r.names(n)).max()?;
            Some(((close, r.params.len()), r.q))
        })
        .max()
        .map(|((close, _), q)| (q, close))
}

/// A simple index page's form, as a request's Accept chooses it (PEP
/// 691). The hosted pages, a group's project list and a proxy's
/// project page all choose by [`Form::of`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// The JSON, application/vnd.pypi.simple.v1+json.
    Json,
    /// The HTML as text/html.
    Html,
    /// The HTML as PEP 691 names it, application/vnd.pypi.simple.v1+html.
    PepHtml,
}

impl Form {
    /// The form `accept` asks for. Each form weighs what the range
    /// closest to it gives (see [`weight`]); the `latest` names are the
    /// v1 forms' (PEP 691: the version served). The HTML weighs what
    /// text/html is given, and what its PEP 691 names are where the
    /// client names those (itself or by `application/*`), not by `*/*`,
    /// which gives text/html as much. JSON when its q-value is above 0
    /// and above the HTML's, or as high by a range as close; a tie
    /// through `*/*` alone, as no Accept is (PEP 691), is HTML, the form
    /// every simple-index client reads. The HTML is sent as PEP 691
    /// names it when that name outweighs text/html, as text/html
    /// otherwise (a tie too: the name every client knows).
    pub fn of(accept: &str) -> Form {
        let json = weight(accept, &[crate::JSON_TYPE, LATEST_JSON]);
        let pep = weight(accept, &[V1_HTML, LATEST_HTML]).filter(|&(_, c)| c > 0);
        let text = weight(accept, &["text/html"]);
        let html = text.max(pep);
        if let Some(j) = json
            && j.0 > 0
            && html.is_none_or(|h| j > h || (j == h && j.1 > 0))
        {
            return Form::Json;
        }
        match pep {
            Some(p) if p.0 > 0 && text.is_none_or(|t| p > t) => Form::PepHtml,
            _ => Form::Html,
        }
    }

    /// Its Content-Type: the v1 type of the form, whichever of its
    /// names was asked for (PEP 691 has the server answer with the
    /// version it serves).
    pub fn content_type(self) -> &'static str {
        match self {
            Form::Json => crate::JSON_TYPE,
            Form::Html => "text/html; charset=utf-8",
            Form::PepHtml => V1_HTML,
        }
    }

    pub fn is_json(self) -> bool {
        self == Form::Json
    }
}

/// Whether `accept` asks for a simple index page's JSON form rather
/// than its HTML (see [`Form::of`]).
pub fn wants_json(accept: &str) -> bool {
    Form::of(accept).is_json()
}

/// A directory of the simple index: its page, JSON or HTML as asked
/// (see [`Form`]), revalidated: an If-None-Match (`inm`) that names its
/// ETag (weakly too) or `*` is answered 304, with the ETag,
/// Cache-Control and Vary the page has (a cache takes a 304's in place
/// of what it kept), and no body nor a body's headers; by GET and HEAD.
/// The ETag is the file's, the same for both names of the HTML: the
/// bytes are the same.
pub async fn index_page(
    r: &RepoInfo,
    t: &Tree,
    accept: Option<String>,
    inm: Option<String>,
    head: bool,
) -> Option<Response> {
    let form = Form::of(accept.as_deref().unwrap_or(""));
    let name = if form.is_json() {
        "index.json"
    } else {
        "index.html"
    };
    let Some(Entry::Blob { sha256, size, .. }) = t.get(name) else {
        return None;
    };
    let etag = format!("\"{}\"", sha256.hex());
    let fresh = inm
        .as_deref()
        .is_some_and(|v| pkgpod_proto::cache::inm_matches(v, &etag));
    let mut resp = if fresh {
        reply::status(StatusCode::NOT_MODIFIED)
    } else {
        let body = if head {
            body::empty()
        } else {
            body::full(tokio::fs::read(r.store().path(sha256)).await.ok()?)
        };
        let mut resp = Response::new(body);
        let h = resp.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(form.content_type()),
        );
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(*size));
        resp
    };
    let h = resp.headers_mut();
    // A new upload shows at once; the ETag makes revalidating cheap.
    pkgpod_proto::cache::set(h, pkgpod_proto::cache::Class::Index, StatusCode::OK);
    h.insert(header::VARY, HeaderValue::from_static("Accept"));
    if let Ok(v) = HeaderValue::from_str(&etag) {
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
                    Err(e) => return text(e.status(), e.to_string()),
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
    // Into the repository the request found, not one made again under
    // its name since.
    let (app2, r, actor) = (app.clone(), repo.clone(), caller.name().to_string());
    let res = tokio::task::spawn_blocking(move || {
        app2.engine()
            .upload(&r, &up, &json!({}), &actor)
            // The same file again changes nothing: no row.
            .inspect(|o| {
                if o.version.is_some() {
                    app2.audit_in(&actor, "upload", &r, &o.summary);
                }
            })
    })
    .await;
    match res {
        Ok(Ok(out)) => text(StatusCode::OK, out.summary),
        // twine --skip-existing looks for "already exists".
        Ok(Err(pkgpod_engine::Error::Conflict(m))) => text(StatusCode::BAD_REQUEST, m),
        Ok(Err(pkgpod_engine::Error::Deleted(m))) => text(StatusCode::NOT_FOUND, m),
        // The server's own failure is told in words that name no path.
        Ok(Err(e)) => match app.failed(&e) {
            Some(f) => text(f.status(), f.to_string()),
            None => text(StatusCode::BAD_REQUEST, e.to_string()),
        },
        Err(_) => {
            let f = pkgpod_proto::Failed::default();
            text(f.status(), f.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept() {
        let pip = "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01";
        assert_eq!(weight(pip, &[crate::JSON_TYPE]), Some((1000, 2)));
        assert_eq!(weight(pip, &["text/html"]), Some((10, 2)));
        assert_eq!(weight("text/html", &[crate::JSON_TYPE]), None);
        assert_eq!(weight("*/*", &["text/html"]), Some((1000, 0)));
        assert_eq!(
            weight("text/*;q=0.3, */*;q=0.9", &["text/html"]),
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
    /// values clients send, other formats' among them, keep the answer
    /// they had.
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
            // What clients send to pypi pages, other formats' too, as
            // today.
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

    /// PEP 691's `latest` names are the current version's forms, and
    /// Accept is parsed as RFC 9110 has it but for what follows a q: a
    /// comma or a semicolon in a quoted string (a backslash escaping in
    /// it) separates nothing; a range applies to a form only if the
    /// form has its parameters (every form is UTF-8: charset=utf-8
    /// applies to each), and of those that apply the one with more
    /// parameters is the more specific; a range out of the grammar (an
    /// unclosed quote, a parameter that is no `name=value`, spaces
    /// around the `=`, a quoted q-value) is left out; parameters after
    /// q are not the range's but RFC 7231's accept-ext, ignored.
    #[test]
    fn pypi_accept_knows_latest_and_reads_parameters() {
        let rows: &[(&str, bool)] = &[
            ("application/vnd.pypi.simple.latest+json", true),
            ("Application/VND.PyPI.Simple.Latest+JSON", true),
            (
                "application/vnd.pypi.simple.latest+json, text/html; q=0.5",
                true,
            ),
            (
                "text/html, application/vnd.pypi.simple.latest+json; q=0.5",
                false,
            ),
            (
                "application/vnd.pypi.simple.latest+json; q=0, text/html",
                false,
            ),
            ("application/vnd.pypi.simple.latest+html", false),
            (
                "application/vnd.pypi.simple.latest+html, application/vnd.pypi.simple.latest+json; q=0.5",
                false,
            ),
            // A quoted string is one value, commas, semicolons and an
            // escaped quote in it.
            (
                "application/vnd.pypi.simple.v1+json; q=0.5, image/png; x=\"a, text/html, b\"",
                true,
            ),
            (
                "application/vnd.pypi.simple.v1+json; q=0.5, image/png; x=\"a\\\", text/html; q=1, b\"",
                true,
            ),
            (
                "text/html; x=\", application/vnd.pypi.simple.v1+json, y=\"",
                false,
            ),
            (
                "application/vnd.pypi.simple.v1+json; q=0.5, text/html; x=\"never closed, text/html",
                true,
            ),
            // The more specific of the ranges that apply.
            (
                "text/html; q=0.9, text/html; charset=utf-8; q=0.1, application/vnd.pypi.simple.v1+json; q=0.5",
                true,
            ),
            (
                "text/html; charset=utf-8; q=0.1, text/html; q=0.9, application/vnd.pypi.simple.v1+json; q=0.5",
                true,
            ),
            (
                "text/html; q=0.9, text/html; Charset=\"UTF-8\"; q=0.1, application/vnd.pypi.simple.v1+json; q=0.5",
                true,
            ),
            (
                "text/*; charset=utf-8; q=0.1, text/html; q=0.9, application/vnd.pypi.simple.v1+json; q=0.5",
                false,
            ),
            // A range with a parameter the form lacks does not apply.
            (
                "application/vnd.pypi.simple.v1+json; q=0.5, text/html; level=1",
                true,
            ),
            (
                "application/vnd.pypi.simple.v1+json; q=0.5, text/html; charset=latin1",
                true,
            ),
            (
                "application/vnd.pypi.simple.v1+json; charset=utf-8, text/html; q=0.5",
                true,
            ),
            (
                "application/vnd.pypi.simple.v1+json; charset=latin1, text/html; q=0.5",
                false,
            ),
            // Out of the grammar: left out.
            (
                "application/vnd.pypi.simple.v1+json; q=0.5, text/html; level",
                true,
            ),
            (
                "text/html; q=0.1, application/vnd.pypi.simple.v1+json; q = 0.5",
                false,
            ),
            (
                "application/vnd.pypi.simple.v1+json; q=\"1\", text/html; q=0.5",
                false,
            ),
            (
                "application/vnd.pypi.simple.v1+json; q=0.5, text/html x; q=0.9",
                true,
            ),
            // After q: not the range's.
            (
                "application/vnd.pypi.simple.v1+json; q=0.5, text/html; q=0.9; level=1",
                false,
            ),
            // An empty parameter or element is no fault.
            (
                "application/vnd.pypi.simple.v1+json;; q=0.5;, , text/html; q=0.1",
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

    /// A page is sent with the type of the form asked for: the HTML as
    /// application/vnd.pypi.simple.v1+html when that name (or its
    /// `latest`, or `application/*`) outweighs text/html, as text/html
    /// otherwise (no Accept, `*/*`, a tie); a `latest` name is answered
    /// with the v1 type.
    #[test]
    fn pypi_forms_name_their_content_type() {
        let (json, html, pep) = (
            crate::JSON_TYPE,
            "text/html; charset=utf-8",
            "application/vnd.pypi.simple.v1+html",
        );
        let rows: &[(&str, &str)] = &[
            ("", html),
            ("*/*", html),
            ("text/html", html),
            ("text/*", html),
            ("application/json", html),
            ("application/vnd.pypi.simple.v1+html", pep),
            ("Application/VND.PyPI.Simple.V1+HTML", pep),
            ("application/vnd.pypi.simple.latest+html", pep),
            ("application/vnd.pypi.simple.latest+json", json),
            ("application/vnd.pypi.simple.v1+json", json),
            ("application/vnd.pypi.simple.v1+html; charset=utf-8", pep),
            ("application/vnd.pypi.simple.v1+html; charset=latin1", html),
            ("application/vnd.pypi.simple.v1+html, */*", pep),
            ("application/vnd.pypi.simple.v1+html, text/html", html),
            ("text/html, application/vnd.pypi.simple.v1+html", html),
            ("text/html; q=0.5, application/vnd.pypi.simple.v1+html", pep),
            (
                "application/vnd.pypi.simple.v1+html; q=0.5, text/html",
                html,
            ),
            ("application/vnd.pypi.simple.v1+html; q=0.5, text/*", html),
            ("application/vnd.pypi.simple.v1+html; q=0", html),
            (
                "application/vnd.pypi.simple.v1+json; q=0, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01",
                pep,
            ),
            (
                "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01",
                json,
            ),
            ("application/*", json),
            (
                "application/*, application/vnd.pypi.simple.v1+json; q=0",
                pep,
            ),
            (
                "application/*, application/vnd.pypi.simple.v1+json; q=0, text/html",
                html,
            ),
            (
                "application/vnd.pypi.simple.latest+json; q=0, application/vnd.pypi.simple.latest+html",
                pep,
            ),
        ];
        let wrong: Vec<_> = rows
            .iter()
            .filter(|(a, want)| Form::of(a).content_type() != *want)
            .map(|(a, want)| format!("{a:?}: {}, {want} expected", Form::of(a).content_type()))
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

    /// The normalized name is a path segment of the Location, encoded
    /// as a path is: a '?' or '#' in it does not cut the path, a
    /// newline does not make the redirect fail.
    #[test]
    fn a_redirect_encodes_the_name() {
        let rel = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let mut wrong = Vec::new();
        for (name, raw, want) in [
            ("A?B", "/r/simple/A%3FB/", "/r/simple/a%3Fb/"),
            ("C#d_E", "/r/simple/C%23d_E", "/r/simple/c%23d-e/"),
            ("He\nllo", "/r/simple/He%0Allo/", "/r/simple/he%0Allo/"),
        ] {
            let got = redirect(&rel(&["simple", name]), raw).map(|r| {
                let at = r.headers().get(header::LOCATION);
                (r.status(), at.map(|v| v.to_str().unwrap().to_string()))
            });
            let w = (StatusCode::PERMANENT_REDIRECT, Some(want.to_string()));
            if got.as_ref() != Some(&w) {
                wrong.push(format!("{name:?}: {got:?}, {w:?} expected"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
