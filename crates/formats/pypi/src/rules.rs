// SPDX-License-Identifier: AGPL-3.0-only

//! PyPI's rules for proxies and groups, which the server's proxy and
//! group serving ask: a project's page (a document, asked for upstream
//! in PEP 691 JSON at the upstream index's address of it, and served as
//! JSON or HTML as asked, its files through the proxy) and its files
//! (fetched from where that page says and checked against its sha256,
//! a PEP 658 `.metadata` too); what a group asks its members for, and
//! its list of their projects.

use std::collections::{BTreeMap, BTreeSet};

use http::{HeaderMap, HeaderValue, header};
use pkgpod_base::percent::{percent_decode, percent_encode};
use pkgpod_engine::cache::CacheKind;
use pkgpod_proto::body::Response;
use pkgpod_proto::rules::{
    Asked, BoxFuture, Doc, Expect, FallbackCx, GroupAsk, GroupRules, MAX_LOCATE, Made, ProxyCx,
    ProxyRules, rfc3339,
};
use serde_json::{Value, json};

use crate::protocol::Form;

/// PyPI's rules, for its proxies and its groups.
pub struct Rules;

/// A project's page (metadata) and its files (`files/<project>/<file>`,
/// with PEP 658 `.metadata`), by the project's name normalized. A name
/// that normalizes to nothing (`-`) names no project: it is not asked
/// for (its page would be the upstream index's `simple//`).
fn classify(rel: &[String]) -> Option<Asked> {
    let a = |path: String, kind, name: String, version: String, count| Asked {
        path,
        kind,
        name,
        version,
        count,
        url: None,
        expect: None,
    };
    match rel {
        [s, p] if s == "simple" => {
            let n = crate::normalize(p);
            if n.is_empty() {
                return None;
            }
            Some(a(
                format!("simple/{}/", percent_encode(&n)),
                CacheKind::Meta,
                n,
                String::new(),
                false,
            ))
        }
        [f, p, file] if f == "files" => {
            let n = crate::normalize(p);
            if n.is_empty() {
                return None;
            }
            let meta = file.ends_with(".metadata");
            let version = file_version(file.trim_end_matches(".metadata")).to_string();
            Some(a(
                format!("files/{}/{}", percent_encode(&n), percent_encode(file)),
                CacheKind::File,
                n,
                version,
                !meta,
            ))
        }
        _ => None,
    }
}

/// The version a distribution's file name gives (an sdist's
/// `<name>-<version>.tar.gz` or `.zip`, a wheel's
/// `<name>-<version>-<tags>.whl`); "" where it gives none. What a file's
/// request, a page's versions and the versions left out of a page read.
pub fn file_version(file: &str) -> &str {
    file.strip_suffix(".tar.gz")
        .or_else(|| file.strip_suffix(".zip"))
        .and_then(|x| x.rsplit_once('-').map(|y| y.1))
        .or_else(|| file.strip_suffix(".whl").and_then(|x| x.split('-').nth(1)))
        .unwrap_or("")
}

/// The versions of a project's page (PEP 691 JSON), by its files' names,
/// each with the earliest `upload-time` of its files (PEP 700), where
/// they give one.
fn page_versions(v: &Value) -> Vec<(String, Option<i64>)> {
    let mut out: BTreeMap<&str, Option<i64>> = BTreeMap::new();
    for f in v["files"].as_array().into_iter().flatten() {
        let ver = f["filename"].as_str().map_or("", file_version);
        if ver.is_empty() {
            continue;
        }
        let t = f["upload-time"].as_str().and_then(rfc3339);
        let at = out.entry(ver).or_insert(t);
        *at = match (*at, t) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, y) => x.or(y),
        };
    }
    out.into_iter().map(|(v, t)| (v.to_string(), t)).collect()
}

/// The files of a project's page (PEP 691 JSON), by name, each with its
/// own `upload-time` (PEP 700) where it gives one: what a proxy's
/// cooldown dates each file by (one added to an old release is as new
/// as it is). None where the page is not such JSON.
pub fn file_times(page: &[u8]) -> BTreeMap<String, Option<i64>> {
    let Ok(v) = serde_json::from_slice::<Value>(page) else {
        return BTreeMap::new();
    };
    v["files"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| {
            let name = f["filename"].as_str()?;
            Some((
                name.to_string(),
                f["upload-time"].as_str().and_then(rfc3339),
            ))
        })
        .collect()
}

/// A project's page (PEP 691 JSON) with the versions `hidden` left out:
/// their files, and their entries in the PEP 700 `versions` list where
/// it has one; and the files `hidden` names (a file's name is no
/// version: those a cooldown holds back by their own upload time, of a
/// version that is not). Nothing changes where `hidden` is empty.
fn leave_out(v: &mut Value, hidden: &BTreeSet<String>) {
    if hidden.is_empty() {
        return;
    }
    if let Some(files) = v.get_mut("files").and_then(Value::as_array_mut) {
        files.retain(|f| {
            let name = f["filename"].as_str().unwrap_or("");
            !hidden.contains(file_version(name)) && !hidden.contains(name)
        });
    }
    if let Some(vs) = v.get_mut("versions").and_then(Value::as_array_mut) {
        vs.retain(|x| !x.as_str().is_some_and(|x| hidden.contains(x)));
    }
}

/// `rel` as a URL against the document at `doc` (`../../files/x`).
pub fn resolve(doc: &str, rel: &str) -> Option<String> {
    if rel.starts_with("https://") || rel.starts_with("http://") {
        return Some(rel.to_string());
    }
    let (scheme, rest) = doc.split_once("://")?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let mut segs: Vec<&str> = if rel.starts_with('/') {
        Vec::new()
    } else {
        let mut v: Vec<&str> = path.split('/').collect();
        v.pop();
        v
    };
    for s in rel.trim_start_matches('/').split('/') {
        match s {
            ".." => {
                segs.pop();
            }
            "." => {}
            s => segs.push(s),
        }
    }
    Some(format!("{scheme}://{host}/{}", segs.join("/")))
}

/// Where file `a` is upstream and what it must hash to, as its
/// project's page (`doc`, PEP 691 JSON, at `doc_url`) says: the URL of
/// the file of its name, resolved against the page, and its sha256 (a
/// `.metadata`'s, the core metadata's). False where the page names no
/// such file, or names it with no URL.
fn file(a: &mut Asked, doc: &Value, doc_url: &str) -> bool {
    let file = a.path.rsplit('/').next().unwrap_or("").to_string();
    let file = String::from_utf8_lossy(&percent_decode(&file)).into_owned();
    let (want, meta) = match file.strip_suffix(".metadata") {
        Some(f) => (f.to_string(), true),
        None => (file.clone(), false),
    };
    for f in doc["files"].as_array().into_iter().flatten() {
        if f["filename"].as_str() != Some(want.as_str()) {
            continue;
        }
        let Some(u) = f["url"]
            .as_str()
            .and_then(|u| resolve(doc_url, u.split('#').next().unwrap_or(u)))
        else {
            return false;
        };
        let hashes = if meta {
            f.get("core-metadata")
                .or_else(|| f.get("dist-info-metadata"))
        } else {
            f.get("hashes")
        };
        a.expect = hashes
            .and_then(|h| h["sha256"].as_str())
            .map(|h| Expect::Sha256(h.to_ascii_lowercase()));
        a.url = Some(if meta { format!("{u}.metadata") } else { u });
        return true;
    }
    false
}

/// `s` for HTML text and attributes, as the server escapes it.
fn html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// A request's Accept as one list, as the server reads it for a hosted
/// repository's page: its lines joined by commas (RFC 9110, 5.3), but
/// those that are not text; None without a line.
fn accept_of(h: &HeaderMap) -> Option<String> {
    let lines: Vec<&str> = h
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    (!lines.is_empty()).then(|| lines.join(","))
}

/// The form a request with headers `h` asks a page in (see [`Form`]).
fn form_of(h: &HeaderMap) -> Form {
    Form::of(accept_of(h).as_deref().unwrap_or(""))
}

/// A project's page from its PEP 691 JSON, its files through here (the
/// project's name encoded in their links, as a path is), in the `form`
/// asked for, as a hosted repository's page is answered to a request
/// with headers `h`: asked for again each time, with an ETag of the
/// bytes sent (an If-None-Match that names it is answered 304), a HEAD
/// having the GET's headers; HTML or JSON at one URL, so it says it
/// varies by Accept, its 304 too.
fn page(h: &HeaderMap, v: &Value, base: &str, project: &str, form: Form, head: bool) -> Response {
    let mut files = Vec::new();
    let mut links = String::new();
    for f in v["files"].as_array().into_iter().flatten() {
        let Some(name) = f["filename"].as_str() else {
            continue;
        };
        let url = format!(
            "{base}files/{}/{}",
            percent_encode(project),
            percent_encode(name)
        );
        let mut g = f.clone();
        g["url"] = json!(url);
        let sha = f["hashes"]["sha256"].as_str().unwrap_or("");
        let mut a = format!("<a href=\"{}#sha256={}\"", html(&url), html(sha));
        if let Some(r) = f["requires-python"].as_str() {
            a.push_str(&format!(" data-requires-python=\"{}\"", html(r)));
        }
        match &f["yanked"] {
            Value::String(y) => a.push_str(&format!(" data-yanked=\"{}\"", html(y))),
            Value::Bool(true) => a.push_str(" data-yanked=\"\""),
            _ => {}
        }
        if let Some(m) = f
            .get("core-metadata")
            .or_else(|| f.get("dist-info-metadata"))
            .and_then(|m| m["sha256"].as_str())
        {
            a.push_str(&format!(
                " data-core-metadata=\"sha256={0}\" data-dist-info-metadata=\"sha256={0}\"",
                html(m)
            ));
        }
        a.push_str(&format!(">{}</a><br/>\n", html(name)));
        links.push_str(&a);
        files.push(g);
    }
    let body = if form.is_json() {
        let mut out = v.clone();
        out["files"] = json!(files);
        out.to_string()
    } else {
        format!(
            "<!DOCTYPE html>\n<html>\n<head><meta name=\"pypi:repository-version\" content=\"1.0\"><title>Links for {0}</title></head>\n<body>\n<h1>Links for {0}</h1>\n{links}</body>\n</html>\n",
            html(project)
        )
    };
    let mut r = pkgpod_proto::reply::document(h, head, form.content_type(), body);
    r.headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Accept"));
    r
}

/// The list of projects `names` (PEP 503 HTML, or PEP 691 JSON when
/// Accept weighs it first, the HTML named as asked: the form a hosted
/// repository's page would have, see [`Form`]): at one URL, so it says
/// it varies by Accept; its ETag is of the body it sends (answered 304
/// to If-None-Match), and a HEAD has its headers. `incomplete`, a line
/// of the HTML saying what it may lack.
fn projects(names: &[String], h: &HeaderMap, head: bool, incomplete: Option<&str>) -> Response {
    let form = form_of(h);
    let body = if form.is_json() {
        json!({
            "meta": {"api-version": "1.1"},
            "projects": names.iter().map(|n| json!({"name": n})).collect::<Vec<_>>(),
        })
        .to_string()
    } else {
        let mut s = String::from(
            "<!DOCTYPE html>\n<html><head><meta name=\"pypi:repository-version\" content=\"1.1\"><title>Simple index</title></head><body>\n",
        );
        if let Some(l) = incomplete {
            s.push_str(&format!("<p>{}</p>\n", html(l)));
        }
        for n in names {
            let n = html(n);
            s.push_str(&format!("<a href=\"{n}/\">{n}</a><br>\n"));
        }
        s.push_str("</body></html>\n");
        s
    };
    let mut r = pkgpod_proto::reply::document(h, head, form.content_type(), body);
    r.headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Accept"));
    r
}

impl ProxyRules for Rules {
    fn classify(&self, rel: &[String]) -> Option<Asked> {
        classify(rel)
    }

    /// A project's page is asked for in PEP 691 JSON.
    fn accept(&self, a: &Asked) -> Option<&'static str> {
        (a.kind == CacheKind::Meta).then_some(crate::JSON_TYPE)
    }

    /// A project's page asked for by a name not normalized: there, as at
    /// a hosted repository (PEP 503), before its upstream is asked (it
    /// is asked for the normalized name alone).
    fn redirect(&self, rel: &[String], raw_path: &str) -> Option<Response> {
        crate::protocol::redirect(rel, raw_path)
    }

    /// The upstream is an index (…/simple/): a project's page is its
    /// page there; a file not kept yet is where that page says, and
    /// must hash to what it says.
    fn prepare<'a>(
        &'a self,
        cx: &'a dyn ProxyCx,
        a: &'a mut Asked,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            if a.kind == CacheKind::Meta {
                a.url = Some(format!("{}{}/", cx.base(), percent_encode(&a.name)));
                return Ok(true);
            }
            let project = percent_encode(&a.name);
            let doc_url = format!("{}{project}/", cx.base());
            let doc = Asked {
                path: format!("simple/{project}/"),
                kind: CacheKind::Meta,
                name: a.name.clone(),
                version: String::new(),
                count: false,
                url: Some(doc_url.clone()),
                expect: None,
            };
            let Some(b) = cx.doc(&doc).await? else {
                return Ok(false);
            };
            let Ok(v) = serde_json::from_slice::<Value>(&b) else {
                return Ok(false);
            };
            Ok(file(a, &v, &doc_url))
        })
    }

    fn makes(&self, a: &Asked) -> bool {
        a.kind == CacheKind::Meta
    }

    fn leaves_out(&self, a: &Asked) -> bool {
        a.kind == CacheKind::Meta
    }

    /// A project page's versions, by its files' names, each with the
    /// earliest upload time of its files.
    fn versions(&self, a: &Asked, bytes: &[u8]) -> Option<Vec<(String, Option<i64>)>> {
        if a.kind != CacheKind::Meta {
            return None;
        }
        let v: Value = serde_json::from_slice(bytes).ok()?;
        Some(page_versions(&v))
    }

    /// A project's page, JSON or HTML as Accept weighs them, the HTML
    /// named as asked: as at a hosted repository. The files of the
    /// versions left out are not on it.
    fn make(&self, a: &Asked, doc: Doc<'_>) -> Made {
        let Ok(mut v) = serde_json::from_slice::<Value>(doc.bytes) else {
            return Made::Unreadable("the upstream's project page is not PEP 691 JSON");
        };
        leave_out(&mut v, doc.hidden);
        let form = form_of(doc.headers);
        Made::Reply(page(doc.headers, &v, doc.base, &a.name, form, doc.head))
    }

    /// A name that normalizes to nothing names no project (its page
    /// would be the upstream index's `simple//`).
    fn name_doc(&self, name: &str) -> Option<String> {
        (!name.is_empty()).then(|| format!("simple/{}/", percent_encode(name)))
    }

    /// Fallbacks taken: a file's sha256 is known before it is fetched.
    fn check_settings(
        &self,
        _upstream: Option<&pkgpod_base::addr::Address>,
        _fallbacks: &[&pkgpod_base::addr::Address],
    ) -> Result<(), String> {
        Ok(())
    }

    /// A fallback is an index as the upstream is: a file is where its
    /// project's page there (PEP 691 JSON) says the file of its name is.
    /// What it must hash to is still what the upstream's page said.
    fn locate<'a>(&'a self, cx: &'a dyn FallbackCx, a: &'a Asked) -> BoxFuture<'a, Option<String>> {
        Box::pin(async move {
            if a.kind != CacheKind::File || a.expect.is_none() {
                return None;
            }
            let doc_url = format!("{}{}/", cx.base(), percent_encode(&a.name));
            let b = cx.get(&doc_url, Some(crate::JSON_TYPE), MAX_LOCATE).await?;
            let v: Value = serde_json::from_slice(&b).ok()?;
            let mut there = a.clone();
            file(&mut there, &v, &doc_url).then_some(())?;
            there.url
        })
    }
}

impl GroupRules for Rules {
    fn ask(&self, rel: &[String], _dir_url: bool) -> GroupAsk {
        match rel {
            [] => GroupAsk::Note,
            [s] if s == "simple" => GroupAsk::Packages,
            [s, p, ..] if s == "simple" || s == "files" => GroupAsk::Name(crate::normalize(p)),
            [l, ..] if l.starts_with('@') => GroupAsk::Nothing,
            _ => GroupAsk::First,
        }
    }

    /// A project's directory is its PEP 503 name already.
    fn canon(&self, exact: &str) -> String {
        crate::normalize(exact)
    }

    /// Whatever member is first: a hosted member answers the address
    /// with a redirect to its own project list, which the group's is
    /// not.
    fn note(&self, _group: &str, base: &str) -> Option<String> {
        Some(format!(
            "  pip install --index-url {base}simple/ <project>\n"
        ))
    }

    fn publish(&self, _group: &str, base: &str) -> Option<String> {
        Some(format!(
            "  twine upload --repository-url {base} -u __token__ dist/*\n"
        ))
    }

    fn packages(
        &self,
        names: &[String],
        h: &HeaderMap,
        head: bool,
        incomplete: Option<&str>,
    ) -> Option<Response> {
        Some(projects(names, h, head, incomplete))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use http::StatusCode;
    use pkgpod_proto::body;

    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    async fn text(r: Response) -> String {
        let b = body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        String::from_utf8(b.to_vec()).unwrap()
    }

    /// Each header `k` of `r`, joined.
    fn hd(r: &Response, k: header::HeaderName) -> String {
        let all: Vec<&str> = r
            .headers()
            .get_all(k)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        all.join(", ")
    }

    /// What each request is, as a proxy asks its upstream for it: its
    /// kind, project (normalized), cache path, version and whether it
    /// counts; the project and the file encoded in the path, a
    /// `.metadata` (PEP 658) not counted. A name that normalizes to
    /// nothing, the project list, a label's path and any other are
    /// nothing to ask. A project's page is asked for in PEP 691 JSON,
    /// and made for the client from what is kept; a file is served as
    /// kept.
    #[test]
    fn what_a_proxy_asks() {
        let file = CacheKind::File;
        let meta = CacheKind::Meta;
        // Kind, project, cache path, version, counted.
        type Is = (CacheKind, &'static str, &'static str, &'static str, bool);
        let rows: &[(&[&str], Option<Is>)] = &[
            (
                &["simple", "hello"],
                Some((meta, "hello", "simple/hello/", "", false)),
            ),
            (
                &["simple", "Up_Pkg"],
                Some((meta, "up-pkg", "simple/up-pkg/", "", false)),
            ),
            (
                &["simple", "Foo..Bar"],
                Some((meta, "foo-bar", "simple/foo-bar/", "", false)),
            ),
            (
                &["simple", "a b"],
                Some((meta, "a b", "simple/a%20b/", "", false)),
            ),
            (
                &["simple", "h%llo"],
                Some((meta, "h%llo", "simple/h%25llo/", "", false)),
            ),
            (
                &["simple", "a?b"],
                Some((meta, "a?b", "simple/a%3Fb/", "", false)),
            ),
            (
                &["simple", "-acme-"],
                Some((meta, "acme", "simple/acme/", "", false)),
            ),
            (&["simple", "-"], None),
            (&["simple", "_."], None),
            (&["simple", ""], None),
            (&["simple"], None),
            (&["simple", "hello", ""], None),
            (&["simple", "hello", "index.json"], None),
            (
                &["files", "Hello_World", "Hello_World-1.0.0.tar.gz"],
                Some((
                    file,
                    "hello-world",
                    "files/hello-world/Hello_World-1.0.0.tar.gz",
                    "1.0.0",
                    true,
                )),
            ),
            (
                &["files", "up-pkg", "up_pkg-1.0.0-py3-none-any.whl"],
                Some((
                    file,
                    "up-pkg",
                    "files/up-pkg/up_pkg-1.0.0-py3-none-any.whl",
                    "1.0.0",
                    true,
                )),
            ),
            (
                &["files", "up-pkg", "up_pkg-1.0.0-py3-none-any.whl.metadata"],
                Some((
                    file,
                    "up-pkg",
                    "files/up-pkg/up_pkg-1.0.0-py3-none-any.whl.metadata",
                    "1.0.0",
                    false,
                )),
            ),
            (
                &["files", "acme", "acme-1.0.whl.metadata.metadata"],
                Some((
                    file,
                    "acme",
                    "files/acme/acme-1.0.whl.metadata.metadata",
                    "1.0",
                    false,
                )),
            ),
            (
                &["files", "hello", "hello-1.0.zip"],
                Some((file, "hello", "files/hello/hello-1.0.zip", "1.0", true)),
            ),
            (
                &["files", "hello", "nope.whl"],
                Some((file, "hello", "files/hello/nope.whl", "", true)),
            ),
            (
                &["files", "hello", "hello 1.0.tar.gz"],
                Some((file, "hello", "files/hello/hello%201.0.tar.gz", "", true)),
            ),
            (
                &["files", "a#b", "a#b-1.0.tar.gz"],
                Some((file, "a#b", "files/a%23b/a%23b-1.0.tar.gz", "1.0", true)),
            ),
            (
                &["files", "hello", ""],
                Some((file, "hello", "files/hello/", "", true)),
            ),
            (&["files", "-", "x-1.0.tar.gz"], None),
            (&["files", "", "x-1.0.tar.gz"], None),
            (&["files", "hello"], None),
            (&["files"], None),
            (&["files", "hello", "x", "hello-1.0.tar.gz"], None),
            (&["@x", "simple"], None),
            (&["@first", "simple", "hello"], None),
            (&["legacy"], None),
            (&[""], None),
            (&[], None),
        ];
        for (rel, want) in rows {
            let got = Rules.classify(&v(rel)).map(|a| {
                assert_eq!((&a.url, &a.expect), (&None, &None), "{rel:?}");
                (a.kind, a.name, a.path, a.version, a.count)
            });
            let want = want.map(|(k, n, p, ver, c)| (k, n.into(), p.into(), ver.into(), c));
            assert_eq!(got, want, "{rel:?}");
        }
        for (name, doc) in [
            ("hello", Some("simple/hello/")),
            ("a b", Some("simple/a%20b/")),
            ("a?b", Some("simple/a%3Fb/")),
            ("", None),
        ] {
            assert_eq!(Rules.name_doc(name).as_deref(), doc, "{name}");
        }
        let page = Rules.classify(&v(&["simple", "hello"])).unwrap();
        assert_eq!(Rules.accept(&page), Some(crate::JSON_TYPE));
        assert!(Rules.makes(&page));
        let f = Rules
            .classify(&v(&["files", "hello", "hello-1.0.zip"]))
            .unwrap();
        assert_eq!(Rules.accept(&f), None);
        assert!(!Rules.makes(&f));
        // Nothing is another path's read.
        assert_eq!(Rules.view(&v(&["simple", "hello"])), None);
    }

    /// A project's page asked for by a name not normalized is a 308 to
    /// the normalized one, encoded; one normalized, or that normalizes
    /// to nothing, and any other path are not redirected.
    #[test]
    fn a_page_by_a_name_not_normalized_is_redirected() {
        let to = |rel: &[&str], raw: &str| {
            Rules.redirect(&v(rel), raw).map(|r| {
                assert_eq!(r.status(), StatusCode::PERMANENT_REDIRECT);
                hd(&r, header::LOCATION)
            })
        };
        assert_eq!(
            to(&["simple", "Up_Pkg"], "/pp/simple/Up_Pkg/").as_deref(),
            Some("/pp/simple/up-pkg/")
        );
        assert_eq!(
            to(&["simple", "Up_Pkg"], "/pp/simple/Up_Pkg").as_deref(),
            Some("/pp/simple/up-pkg/")
        );
        assert_eq!(
            to(&["simple", "A?B"], "/pp/simple/A%3FB/").as_deref(),
            Some("/pp/simple/a%3Fb/")
        );
        for (rel, raw) in [
            (&["simple", "up-pkg"][..], "/pp/simple/up-pkg/"),
            (&["simple", "-"], "/pp/simple/-/"),
            (&["simple"], "/pp/simple/"),
            (
                &["files", "Up_Pkg", "x-1.0.tar.gz"],
                "/pp/files/Up_Pkg/x-1.0.tar.gz",
            ),
            (&["simple", "Up_Pkg", "x"], "/pp/simple/Up_Pkg/x"),
        ] {
            assert_eq!(to(rel, raw), None, "{rel:?}");
        }
    }

    #[test]
    fn urls_resolve_against_the_page() {
        assert_eq!(
            resolve("http://h/py/simple/foo/", "../../files/foo/foo-1.0.whl").as_deref(),
            Some("http://h/py/files/foo/foo-1.0.whl")
        );
        assert_eq!(
            resolve("http://h/a/b", "/x/y").as_deref(),
            Some("http://h/x/y")
        );
        assert_eq!(
            resolve("http://h/a/", "https://o/z").as_deref(),
            Some("https://o/z")
        );
        assert_eq!(resolve("not a url", "x"), None);
    }

    /// The proxy a test's rules prepare for: one project page (or an
    /// error), and what they asked for.
    struct Fake {
        doc: Result<Option<Vec<u8>>, String>,
        asked: Mutex<Vec<(String, Option<String>)>>,
    }

    impl ProxyCx for Fake {
        fn base(&self) -> &str {
            "https://up.example/simple/"
        }

        fn doc<'a>(&'a self, a: &'a Asked) -> BoxFuture<'a, Result<Option<Vec<u8>>, String>> {
            self.asked
                .lock()
                .unwrap()
                .push((a.path.clone(), a.url.clone()));
            let doc = self.doc.clone();
            Box::pin(async move { doc })
        }
    }

    type Prepared = (
        Result<bool, String>,
        Option<String>,
        Option<Expect>,
        Vec<(String, Option<String>)>,
    );

    /// What the rules prepare request `rel` to, of a proxy whose
    /// upstream's page is `doc`, and what they asked of it.
    async fn prepared(doc: Result<Option<Vec<u8>>, String>, rel: &[&str]) -> Prepared {
        let fake = Fake {
            doc,
            asked: Mutex::new(Vec::new()),
        };
        let mut a = Rules.classify(&v(rel)).unwrap();
        let got = Rules.prepare(&fake, &mut a).await;
        let asked = fake.asked.into_inner().unwrap();
        (got, a.url, a.expect, asked)
    }

    /// A project's page is the upstream index's page of its name; a
    /// file is fetched from where that page (asked as a request for it
    /// is) says, its URL resolved against the page's and cut at '#',
    /// checked against its sha256 (a `.metadata`'s against the core
    /// metadata's, PEP 714's name or PEP 658's). One the page does not
    /// name, or names with no URL, or of a page there is not or that is
    /// not JSON, is not upstream; the page's error is the request's.
    #[tokio::test]
    async fn a_file_is_where_its_page_says() {
        let sha = "AB".repeat(32);
        let page = json!({"name": "acme", "files": [
            {"filename": "acme-1.0.0.tar.gz",
             "url": format!("../../files/acme/acme-1.0.0.tar.gz#sha256={sha}"),
             "hashes": {"sha256": sha}},
            {"filename": "acme-1.0.0-py3-none-any.whl",
             "url": "https://files.example/a/acme-1.0.0-py3-none-any.whl",
             "hashes": {"sha256": "11".repeat(32)},
             "core-metadata": {"sha256": "22".repeat(32)}},
            {"filename": "acme-0.9-py3-none-any.whl",
             "url": "/f/acme-0.9-py3-none-any.whl",
             "hashes": {},
             "dist-info-metadata": {"sha256": "33".repeat(32)}},
            {"filename": "acme-0.1.tar.gz"},
        ]})
        .to_string()
        .into_bytes();
        let page_asked = vec![(
            "simple/acme/".to_string(),
            Some("https://up.example/simple/acme/".to_string()),
        )];
        // A project's page: at the upstream's address of it, nothing
        // asked first.
        let (ok, url, expect, asked) = prepared(Ok(None), &["simple", "Acme"]).await;
        assert_eq!(
            (ok, url.as_deref(), expect, asked),
            (
                Ok(true),
                Some("https://up.example/simple/acme/"),
                None,
                vec![]
            )
        );
        let (ok, url, expect, _) = prepared(Ok(None), &["simple", "a b"]).await;
        assert_eq!(
            (ok, url.as_deref(), expect),
            (Ok(true), Some("https://up.example/simple/a%20b/"), None)
        );
        for (file, want_url, want_sha) in [
            (
                "acme-1.0.0.tar.gz",
                "https://up.example/files/acme/acme-1.0.0.tar.gz",
                "ab".repeat(32),
            ),
            (
                "acme-1.0.0-py3-none-any.whl",
                "https://files.example/a/acme-1.0.0-py3-none-any.whl",
                "11".repeat(32),
            ),
            (
                "acme-1.0.0-py3-none-any.whl.metadata",
                "https://files.example/a/acme-1.0.0-py3-none-any.whl.metadata",
                "22".repeat(32),
            ),
            (
                "acme-0.9-py3-none-any.whl.metadata",
                "https://up.example/f/acme-0.9-py3-none-any.whl.metadata",
                "33".repeat(32),
            ),
        ] {
            let (ok, url, expect, asked) =
                prepared(Ok(Some(page.clone())), &["files", "Acme", file]).await;
            assert_eq!(
                (ok, url.as_deref(), expect, asked),
                (
                    Ok(true),
                    Some(want_url),
                    Some(Expect::Sha256(want_sha)),
                    page_asked.clone()
                ),
                "{file}"
            );
        }
        // Named with no hash: fetched unchecked.
        let (ok, url, expect, _) = prepared(
            Ok(Some(page.clone())),
            &["files", "acme", "acme-0.9-py3-none-any.whl"],
        )
        .await;
        assert_eq!(
            (ok, url.as_deref(), expect),
            (
                Ok(true),
                Some("https://up.example/f/acme-0.9-py3-none-any.whl"),
                None
            )
        );
        for (doc, file) in [
            (Ok(Some(page.clone())), "acme-2.0.tar.gz"),
            (Ok(Some(page.clone())), "acme-0.1.tar.gz"),
            (Ok(None), "acme-1.0.0.tar.gz"),
            (Ok(Some(b"<html>".to_vec())), "acme-1.0.0.tar.gz"),
        ] {
            let (ok, url, _, asked) = prepared(doc, &["files", "acme", file]).await;
            assert_eq!((ok, asked), (Ok(false), page_asked.clone()), "{file}");
            assert_eq!(url, None, "{file}");
        }
        let (ok, ..) = prepared(
            Err("the upstream failed".into()),
            &["files", "acme", "acme-1.0.0.tar.gz"],
        )
        .await;
        assert_eq!(ok, Err("the upstream failed".to_string()));
    }

    /// A kept page that is not JSON is the proxy's 502 in these words.
    #[test]
    fn a_page_not_json_is_unreadable() {
        let a = Rules.classify(&v(&["simple", "hello"])).unwrap();
        let h = HeaderMap::new();
        for bad in [&b"<html>"[..], b""] {
            let doc = Doc {
                bytes: bad,
                view: false,
                base: "http://h/pp/",
                headers: &h,
                head: false,
                hidden: &pkgpod_proto::rules::NO_VERSIONS,
            };
            assert!(matches!(
                Rules.make(&a, doc),
                Made::Unreadable("the upstream's project page is not PEP 691 JSON")
            ));
        }
    }

    /// A project page's versions, by its files' names, each with the
    /// earliest upload time of its files (none where none gives one); a
    /// file whose name gives none, none. A file's request lists none.
    #[test]
    fn a_page_s_versions() {
        let a = Rules.classify(&v(&["simple", "hello"])).unwrap();
        let page = json!({"files": [
            {"filename": "hello-1.0.tar.gz", "upload-time": "2026-01-02T00:00:00Z"},
            {"filename": "hello-1.0-py3-none-any.whl", "upload-time": "2026-01-01T00:00:00.5Z"},
            {"filename": "hello-1.1.zip"},
            {"filename": "hello_x-2.0-py3-none-any.whl", "upload-time": "2026-02-01T00:00:00Z"},
            {"filename": "hello-2.0.tar.gz", "upload-time": "soon"},
            {"filename": "README"},
        ]})
        .to_string();
        assert_eq!(
            Rules.versions(&a, page.as_bytes()).unwrap(),
            [
                ("1.0".to_string(), Some(1_767_225_600)),
                ("1.1".to_string(), None),
                ("2.0".to_string(), Some(1_769_904_000)),
            ]
        );
        assert_eq!(Rules.versions(&a, b"<html>"), None);
        let f = Rules
            .classify(&v(&["files", "hello", "hello-1.0.tar.gz"]))
            .unwrap();
        assert_eq!(f.version, "1.0");
        assert_eq!(Rules.versions(&f, page.as_bytes()), None);
        assert!(Rules.leaves_out(&a) && !Rules.leaves_out(&f));
    }

    /// The versions left out of a project's page go with their files,
    /// HTML and JSON, and from its PEP 700 list; with none to leave out
    /// the page is today's, byte for byte.
    #[tokio::test]
    async fn a_proxy_leaves_versions_out() {
        let page = json!({"meta": {"api-version": "1.1"}, "name": "hello",
        "versions": ["1.0", "1.1"],
        "files": [
            {"filename": "hello-1.0.tar.gz", "url": "a", "hashes": {"sha256": "ab"}},
            {"filename": "hello-1.1-py3-none-any.whl", "url": "b", "hashes": {"sha256": "cd"}},
        ]})
        .to_string();
        let a = Rules.classify(&v(&["simple", "hello"])).unwrap();
        let made = |accept: &'static str, hidden: &[&str]| {
            let hidden: BTreeSet<String> = hidden.iter().map(|x| x.to_string()).collect();
            let mut h = HeaderMap::new();
            h.insert(header::ACCEPT, HeaderValue::from_static(accept));
            let doc = Doc {
                bytes: page.as_bytes(),
                view: false,
                base: "http://h/pp/",
                headers: &h,
                head: false,
                hidden: &hidden,
            };
            let Made::Reply(r) = Rules.make(&a, doc) else {
                panic!("no page");
            };
            text(r)
        };
        let html = "text/html";
        assert_eq!(
            made(html, &[]).await,
            "<!DOCTYPE html>\n<html>\n<head><meta name=\"pypi:repository-version\" content=\"1.0\"><title>Links for hello</title></head>\n<body>\n<h1>Links for hello</h1>\n\
             <a href=\"http://h/pp/files/hello/hello-1.0.tar.gz#sha256=ab\">hello-1.0.tar.gz</a><br/>\n\
             <a href=\"http://h/pp/files/hello/hello-1.1-py3-none-any.whl#sha256=cd\">hello-1.1-py3-none-any.whl</a><br/>\n\
             </body>\n</html>\n"
        );
        assert_eq!(
            made(crate::JSON_TYPE, &[]).await,
            r#"{"meta":{"api-version":"1.1"},"name":"hello","versions":["1.0","1.1"],"files":[{"filename":"hello-1.0.tar.gz","url":"http://h/pp/files/hello/hello-1.0.tar.gz","hashes":{"sha256":"ab"}},{"filename":"hello-1.1-py3-none-any.whl","url":"http://h/pp/files/hello/hello-1.1-py3-none-any.whl","hashes":{"sha256":"cd"}}]}"#
        );
        let body = made(html, &["1.0"]).await;
        assert!(!body.contains("hello-1.0.tar.gz"), "{body}");
        assert!(body.contains("hello-1.1-py3-none-any.whl"), "{body}");
        let got: Value = serde_json::from_str(&made(crate::JSON_TYPE, &["1.0"]).await).unwrap();
        assert_eq!(got["versions"], json!(["1.1"]));
        let files: Vec<&str> = got["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["filename"].as_str().unwrap())
            .collect();
        assert_eq!(files, ["hello-1.1-py3-none-any.whl"]);
        let got: Value =
            serde_json::from_str(&made(crate::JSON_TYPE, &["1.0", "1.1"]).await).unwrap();
        assert_eq!(
            (got["versions"].clone(), got["files"].clone()),
            (json!([]), json!([]))
        );
        // A file left out by its name (a cooldown's, by its own upload
        // time): its version stays, with its other files.
        let got: Value =
            serde_json::from_str(&made(crate::JSON_TYPE, &["hello-1.1-py3-none-any.whl"]).await)
                .unwrap();
        assert_eq!(got["versions"], json!(["1.0", "1.1"]));
        assert_eq!(got["files"].as_array().unwrap().len(), 1);
        assert_eq!(got["files"][0]["filename"], "hello-1.0.tar.gz");
    }

    /// A page's files, each with its own upload time where it gives
    /// one; a page that is not JSON has none.
    #[test]
    fn a_page_s_files_by_their_own_times() {
        let page = json!({"files": [
            {"filename": "hello-1.0.tar.gz", "upload-time": "2020-01-01T00:00:00Z"},
            {"filename": "hello-1.0-py3-none-any.whl", "upload-time": "2026-01-01T00:00:00Z"},
            {"filename": "hello-1.1.zip"},
            {"upload-time": "2026-01-01T00:00:00Z"},
        ]})
        .to_string();
        let got = file_times(page.as_bytes());
        assert_eq!(
            got.into_iter().collect::<Vec<_>>(),
            [
                (
                    "hello-1.0-py3-none-any.whl".to_string(),
                    Some(1_767_225_600)
                ),
                ("hello-1.0.tar.gz".to_string(), Some(1_577_836_800)),
                ("hello-1.1.zip".to_string(), None),
            ]
        );
        assert!(file_times(b"<html>").is_empty());
    }

    /// The page a proxy makes of a kept project page for a request with
    /// Accept `accept` (none if empty) and If-None-Match `inm`.
    fn made(page: &Value, accept: &[&str], inm: Option<&str>, head: bool) -> Response {
        let a = Rules.classify(&v(&["simple", "hello"])).unwrap();
        let mut h = HeaderMap::new();
        for l in accept {
            h.append(header::ACCEPT, HeaderValue::from_str(l).unwrap());
        }
        if let Some(t) = inm {
            h.insert(header::IF_NONE_MATCH, HeaderValue::from_str(t).unwrap());
        }
        let bytes = page.to_string();
        let doc = Doc {
            bytes: bytes.as_bytes(),
            view: false,
            base: "http://h/pp/",
            headers: &h,
            head,
            hidden: &pkgpod_proto::rules::NO_VERSIONS,
        };
        match Rules.make(&a, doc) {
            Made::Reply(r) => r,
            _ => panic!("no page"),
        }
    }

    /// A proxy's project page, HTML or JSON as asked (every Accept line
    /// weighed), says that it varies by Accept, a HEAD has the GET's
    /// length, and its ETag is of the bytes sent: an If-None-Match that
    /// names it is answered 304 with it. Its files are the proxy's, the
    /// project's name and the file's encoded in their links; the HTML
    /// says what PEP 503, 592, 658 and 714 have it say, escaped.
    #[tokio::test]
    async fn a_proxy_s_page() {
        let page = json!({"meta": {"api-version": "1.0"}, "name": "hello",
        "files": [
            {"filename": "hello-1.0.tar.gz", "url": "x",
             "hashes": {"sha256": "0".repeat(64)}},
            {"filename": "hello-1.1-py3-none-any.whl", "url": "y",
             "hashes": {"sha256": "1".repeat(64)},
             "requires-python": ">=3.8",
             "yanked": "it's <bad>",
             "core-metadata": {"sha256": "2".repeat(64)}},
            {"filename": "hello 2.0.tar.gz", "url": "z", "hashes": {},
             "yanked": true},
            {"url": "no name"},
        ]});
        let json_t = crate::JSON_TYPE;
        let pep = "application/vnd.pypi.simple.v1+html";
        for (accept, ct) in [
            (&[][..], "text/html; charset=utf-8"),
            (&["text/html"], "text/html; charset=utf-8"),
            (&[pep], pep),
            (&[json_t], json_t),
            (&["text/html; q=0.5", json_t], json_t),
            (
                &["application/vnd.pypi.simple.v1+json; q=0.5", "text/html"],
                "text/html; charset=utf-8",
            ),
        ] {
            let r = made(&page, accept, None, false);
            let (st, etag, vary, cc, len) = (
                r.status(),
                hd(&r, header::ETAG),
                hd(&r, header::VARY),
                hd(&r, header::CACHE_CONTROL),
                hd(&r, header::CONTENT_LENGTH),
            );
            assert_eq!(hd(&r, header::CONTENT_TYPE), ct, "{accept:?}");
            let body = text(r).await;
            let want = format!("\"{}\"", pkgpod_base::Digest::of(body.as_bytes()).hex());
            assert_eq!(
                (st, etag.as_str(), vary.as_str(), cc.as_str(), len),
                (
                    StatusCode::OK,
                    want.as_str(),
                    "Accept",
                    "no-cache",
                    body.len().to_string()
                ),
                "{accept:?}"
            );
            let r = made(&page, accept, None, true);
            assert_eq!(hd(&r, header::CONTENT_LENGTH), body.len().to_string());
            assert_eq!(text(r).await, "", "HEAD {accept:?}");
            for head in [false, true] {
                let r = made(&page, accept, Some(&etag), head);
                let got = (
                    r.status(),
                    hd(&r, header::ETAG),
                    hd(&r, header::VARY),
                    hd(&r, header::CONTENT_TYPE),
                );
                assert_eq!(
                    got,
                    (
                        StatusCode::NOT_MODIFIED,
                        etag.clone(),
                        "Accept".into(),
                        String::new()
                    ),
                    "{accept:?}"
                );
                assert_eq!(text(r).await, "");
            }
            if ct == json_t {
                let got: Value = serde_json::from_str(&body).unwrap();
                let urls: Vec<&str> = got["files"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|f| f["url"].as_str().unwrap())
                    .collect();
                assert_eq!(
                    urls,
                    [
                        "http://h/pp/files/hello/hello-1.0.tar.gz",
                        "http://h/pp/files/hello/hello-1.1-py3-none-any.whl",
                        "http://h/pp/files/hello/hello%202.0.tar.gz",
                    ]
                );
                assert_eq!(got["name"], "hello");
                assert_eq!(got["meta"], json!({"api-version": "1.0"}));
                assert_eq!(got["files"][1]["yanked"], "it's <bad>");
            } else {
                let sha = |c: &str| c.repeat(64);
                let links = format!(
                    "<a href=\"http://h/pp/files/hello/hello-1.0.tar.gz#sha256={}\">hello-1.0.tar.gz</a><br/>\n\
                     <a href=\"http://h/pp/files/hello/hello-1.1-py3-none-any.whl#sha256={}\" data-requires-python=\"&gt;=3.8\" data-yanked=\"it&#39;s &lt;bad&gt;\" data-core-metadata=\"sha256={2}\" data-dist-info-metadata=\"sha256={2}\">hello-1.1-py3-none-any.whl</a><br/>\n\
                     <a href=\"http://h/pp/files/hello/hello%202.0.tar.gz#sha256=\" data-yanked=\"\">hello 2.0.tar.gz</a><br/>\n",
                    sha("0"),
                    sha("1"),
                    sha("2"),
                );
                assert_eq!(
                    body,
                    format!(
                        "<!DOCTYPE html>\n<html>\n<head><meta name=\"pypi:repository-version\" content=\"1.0\"><title>Links for hello</title></head>\n<body>\n<h1>Links for hello</h1>\n{links}</body>\n</html>\n"
                    ),
                    "{accept:?}"
                );
            }
        }
    }

    /// What each request through a group asks of its members: its
    /// address the group's note; `simple` the members' project list, with
    /// its slash or without (then redirected); a project's page or file
    /// the member that has the project, by its name normalized (one that
    /// normalizes to nothing too); a label's path nothing; any other the
    /// first member that answers.
    #[test]
    fn what_a_group_asks() {
        let name = |n: &str| GroupAsk::Name(n.into());
        let rows: &[(&[&str], bool, GroupAsk)] = &[
            (&[], false, GroupAsk::Note),
            (&[], true, GroupAsk::Note),
            (&["simple"], true, GroupAsk::Packages),
            (&["simple"], false, GroupAsk::Packages),
            (&["simple", "Hello_World"], true, name("hello-world")),
            (&["simple", "hello-world"], false, name("hello-world")),
            (&["simple", "Up_Pkg", "x"], true, name("up-pkg")),
            (&["simple", "index.json"], false, name("index-json")),
            (&["simple", "a b"], true, name("a b")),
            (&["simple", "-"], true, name("")),
            (&["simple", ""], true, name("")),
            (
                &["files", "Up_Pkg", "up_pkg-1.0.0-py3-none-any.whl"],
                false,
                name("up-pkg"),
            ),
            (&["files", "-", "x-1.0.tar.gz"], false, name("")),
            (&["files", "acme"], true, name("acme")),
            (&["files"], true, GroupAsk::First),
            (&["legacy"], true, GroupAsk::First),
            (&["x", "@y"], false, GroupAsk::First),
            (&[""], false, GroupAsk::First),
            (&["@x", "simple"], true, GroupAsk::Nothing),
            (&["@first", "simple", "hello"], true, GroupAsk::Nothing),
            (&["@first"], false, GroupAsk::Nothing),
        ];
        for (rel, dir_url, want) in rows {
            assert_eq!(&Rules.ask(&v(rel), *dir_url), want, "{rel:?} {dir_url}");
        }
        assert_eq!(
            Rules.note("grp", "http://h/grp/").as_deref(),
            Some("  pip install --index-url http://h/grp/simple/ <project>\n")
        );
        assert!(GroupRules::own_write(&Rules, &v(&["legacy"])).is_none());
        assert!(ProxyRules::own_write(&Rules, &v(&["legacy"])).is_none());
    }

    fn root(names: &[String], h: &HeaderMap, head: bool, incomplete: Option<&str>) -> Response {
        Rules.packages(names, h, head, incomplete).unwrap()
    }

    /// A group's project list, HTML or JSON as asked (every Accept line
    /// weighed, one not text left out): it says it varies by Accept, has
    /// an ETag of the body it sends (answered 304 to If-None-Match), and
    /// a HEAD has the GET's headers; a line in its HTML says that it is
    /// incomplete, the JSON as it was.
    #[tokio::test]
    async fn a_group_s_project_list() {
        let names = v(&["hello-world", "o'ther"]);
        let json_t = crate::JSON_TYPE;
        let asked = |lines: &[&[u8]], inm: Option<&str>| {
            let mut m = HeaderMap::new();
            for l in lines {
                m.append(header::ACCEPT, HeaderValue::from_bytes(l).unwrap());
            }
            if let Some(t) = inm {
                m.insert(header::IF_NONE_MATCH, HeaderValue::from_str(t).unwrap());
            }
            m
        };
        let html_body = "<!DOCTYPE html>\n<html><head><meta name=\"pypi:repository-version\" content=\"1.1\"><title>Simple index</title></head><body>\n<a href=\"hello-world/\">hello-world</a><br>\n<a href=\"o&#39;ther/\">o&#39;ther</a><br>\n</body></html>\n";
        let json_body = json!({"meta": {"api-version": "1.1"},
            "projects": [{"name": "hello-world"}, {"name": "o'ther"}]});
        let mut tags = Vec::new();
        for (lines, ct) in [
            (&[][..], "text/html; charset=utf-8"),
            (&[&b"text/html"[..]], "text/html; charset=utf-8"),
            (&[json_t.as_bytes()], json_t),
            (&[b"text/html; q=0.5", json_t.as_bytes()], json_t),
            (&[b"text/html\xff", json_t.as_bytes()], json_t),
            (
                &[b"application/vnd.pypi.simple.v1+json; q=0.5", b"text/html"],
                "text/html; charset=utf-8",
            ),
        ] {
            let r = root(&names, &asked(lines, None), false, None);
            let (etag, vary, len) = (
                hd(&r, header::ETAG),
                hd(&r, header::VARY),
                hd(&r, header::CONTENT_LENGTH),
            );
            assert_eq!(hd(&r, header::CONTENT_TYPE), ct);
            let body = text(r).await;
            if ct == json_t {
                let got: Value = serde_json::from_str(&body).unwrap();
                assert_eq!(got, json_body);
            } else {
                assert_eq!(body, html_body);
            }
            let want = format!("\"{}\"", pkgpod_base::Digest::of(body.as_bytes()).hex());
            assert_eq!(
                (etag.as_str(), vary.as_str(), len),
                (want.as_str(), "Accept", body.len().to_string()),
            );
            let r = root(&names, &asked(lines, None), true, None);
            let got = (
                r.status(),
                hd(&r, header::ETAG),
                hd(&r, header::CONTENT_LENGTH),
            );
            assert_eq!(got, (StatusCode::OK, etag.clone(), body.len().to_string()));
            assert_eq!(text(r).await, "");
            for (inm, st) in [
                (etag.as_str(), StatusCode::NOT_MODIFIED),
                ("*", StatusCode::NOT_MODIFIED),
                ("\"other\"", StatusCode::OK),
            ] {
                let r = root(&names, &asked(lines, Some(inm)), false, None);
                let got = (
                    r.status(),
                    hd(&r, header::ETAG),
                    hd(&r, header::VARY),
                    hd(&r, header::CACHE_CONTROL),
                );
                assert_eq!(
                    got,
                    (st, etag.clone(), "Accept".into(), "no-cache".into()),
                    "{inm}"
                );
                let n = text(r).await.len();
                assert_eq!(n, if st == StatusCode::OK { body.len() } else { 0 });
            }
            let line = "Incomplete: 1 of 2 members could not be read.";
            let r = root(&names, &asked(lines, None), false, Some(line));
            let other = hd(&r, header::ETAG);
            let with = text(r).await;
            if ct == json_t {
                assert_eq!((with.as_str(), other), (body.as_str(), etag.clone()));
            } else {
                assert_eq!(with.replace(&format!("<p>{line}</p>\n"), ""), body);
                assert_ne!(other, etag);
            }
            tags.push(etag);
        }
        assert_ne!(tags[0], tags[2], "HTML and JSON are two bodies");
    }

    /// A fallback at `base` whose every document is `doc` (none: none),
    /// noting what it was asked, in what, and how much at most.
    struct Fb {
        base: &'static str,
        doc: Option<Vec<u8>>,
        asked: std::sync::Mutex<Vec<(String, Option<&'static str>, u64)>>,
    }

    impl pkgpod_proto::rules::FallbackCx for Fb {
        fn base(&self) -> &str {
            self.base
        }

        fn get<'a>(
            &'a self,
            url: &'a str,
            accept: Option<&'static str>,
            limit: u64,
        ) -> BoxFuture<'a, Option<Vec<u8>>> {
            self.asked
                .lock()
                .unwrap()
                .push((url.to_string(), accept, limit));
            let doc = self.doc.clone();
            Box::pin(async move { doc })
        }
    }

    fn fb(base: &'static str, doc: Option<&[u8]>) -> Fb {
        Fb {
            base,
            doc: doc.map(<[u8]>::to_vec),
            asked: Default::default(),
        }
    }

    /// Where `a` is at `cx`, as the rules find it.
    fn located(cx: &Fb, a: &Asked) -> Option<String> {
        let mut f = Rules.locate(cx, a);
        let mut w = std::task::Context::from_waker(std::task::Waker::noop());
        match std::future::Future::poll(f.as_mut(), &mut w) {
            std::task::Poll::Ready(at) => at,
            std::task::Poll::Pending => panic!("not ready"),
        }
    }

    /// A fallback is an index: a file is where its project's page there
    /// (asked in PEP 691 JSON, a few MiB of it at most) says the file of
    /// its name is, resolved against that page; none where the page has
    /// no such file, or is not there. Fallbacks are taken.
    #[test]
    fn fallback_a_file_is_where_the_fallback_s_page_says() {
        let page = br#"{"files":[{"filename":"hello-1.0.0.tar.gz","url":"../../files/hello/hello-1.0.0.tar.gz#sha256=00","hashes":{"sha256":"00"}}]}"#;
        let at = fb("http://127.0.0.1:9/pypi/simple/", Some(page));
        let mut a = classify(&v(&["files", "hello", "hello-1.0.0.tar.gz"])).unwrap();
        a.expect = Some(Expect::Sha256("ab".repeat(32)));
        assert_eq!(
            located(&at, &a).as_deref(),
            Some("http://127.0.0.1:9/pypi/files/hello/hello-1.0.0.tar.gz")
        );
        assert_eq!(
            *at.asked.lock().unwrap(),
            [(
                "http://127.0.0.1:9/pypi/simple/hello/".to_string(),
                Some(crate::JSON_TYPE),
                MAX_LOCATE
            )]
        );
        let other = classify(&v(&["files", "hello", "hello-2.0.0.tar.gz"])).unwrap();
        let other = Asked {
            expect: a.expect.clone(),
            ..other
        };
        assert_eq!(located(&at, &other), None);
        assert_eq!(located(&fb("http://127.0.0.1:9/", None), &a), None);
        let up = pkgpod_base::addr::Address::parse(
            "http://127.0.0.1:9/pypi/simple/",
            pkgpod_base::addr::Use::ProxyUpstream { format: "pypi" },
        )
        .unwrap();
        assert_eq!(Rules.check_settings(Some(&up), &[&up]), Ok(()));
    }
}
