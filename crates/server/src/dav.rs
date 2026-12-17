// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only WebDAV. Collections are derived from the selected immutable
//! snapshot. The latest alias is resolved anew for each request.
use super::{
    App, Catalog, Service, auth,
    error::{ApiError, ApiResult, bad, internal},
    files, m,
};
use axum::{
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use quick_xml::{NsReader, escape::escape, events::Event, name::ResolveResult};
use std::{
    collections::BTreeMap,
    time::{Duration, UNIX_EPOCH},
};

const ALLOW: &str = "OPTIONS, PROPFIND, GET, HEAD";
const ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b'/');
const MAX_CHILDREN: usize = 50_000;
const MAX_XML: usize = 32 << 20;
const DAV: &str = "DAV:";

#[derive(Debug, PartialEq)]
enum Target<'a> {
    Root,
    Repo(&'a str),
    Versions(&'a str),
    Tree(&'a str, Option<u64>, &'a str),
}

fn decode(path: &str) -> ApiResult<String> {
    let bytes = path.as_bytes();
    for (i, &byte) in bytes.iter().enumerate() {
        if byte == b'%'
            && (i + 2 >= bytes.len()
                || !bytes[i + 1..=i + 2].iter().all(u8::is_ascii_hexdigit)
                || bytes[i + 1..=i + 2].eq_ignore_ascii_case(b"2f"))
        {
            return Err(bad("Invalid path encoding"));
        }
    }
    let decoded = percent_decode_str(path)
        .decode_utf8()
        .map_err(|_| bad("Expected a UTF-8 path"))?;
    let trimmed = decoded.strip_suffix('/').unwrap_or(&decoded);
    if trimmed != "/dav"
        && !trimmed
            .strip_prefix("/dav/")
            .is_some_and(|p| !p.is_empty() && !p.split('/').any(str::is_empty))
    {
        return Err(bad("Invalid WebDAV path"));
    }
    Ok(trimmed.to_owned())
}

fn target(path: &str) -> m::Result<Target<'_>> {
    let Some(relative) = path.strip_prefix("/dav/") else {
        return Ok(Target::Root);
    };
    let (repo, rest) = relative.split_once('/').unwrap_or((relative, ""));
    if !m::valid_repo(repo) {
        return Err(m::Error::NotFound);
    }
    let (kind, rest) = rest.split_once('/').unwrap_or((rest, ""));
    let (version, key) = match kind {
        "" => return Ok(Target::Repo(repo)),
        "latest" => (None, rest),
        "versions" if rest.is_empty() => return Ok(Target::Versions(repo)),
        "versions" => {
            let (number, key) = rest.split_once('/').unwrap_or((rest, ""));
            let version = number.parse::<u64>().map_err(|_| m::Error::NotFound)?;
            if version.to_string() != number {
                return Err(m::Error::NotFound);
            }
            (Some(version), key)
        }
        _ => return Err(m::Error::NotFound),
    };
    if !key.is_empty() && !m::valid_path(key) {
        return Err(m::Error::NotFound);
    }
    Ok(Target::Tree(repo, version, key))
}

fn date(seconds: i64) -> String {
    httpdate::fmt_http_date(
        UNIX_EPOCH + Duration::from_secs(seconds.clamp(0, 253_402_300_799) as u64),
    )
}

// Version zero is the empty tree. Pin lookup and timestamp to the same
// commit even if a publish advances latest between two catalog queries.
fn pin(db: &dyn Catalog, repo: &str, requested: Option<u64>) -> m::Result<(u64, i64)> {
    let versions = db.versions(repo, requested.map(|v| v.saturating_add(1)), 1)?;
    let (number, time) = versions
        .first()
        .map(|v| (v.version, v.created_at))
        .unwrap_or((0, 0));
    if requested.is_some_and(|n| n != number) {
        return Err(m::Error::NotFound);
    }
    Ok((number, time))
}

#[derive(Default)]
struct Properties {
    names_only: bool,
    selected: Option<Vec<(String, String)>>,
}

fn properties(body: &[u8]) -> ApiResult<Properties> {
    let malformed = || bad("Expected a DAV:propfind request");
    let text = std::str::from_utf8(body).map_err(|_| malformed())?;
    let mut props = Properties::default();
    if text.trim().is_empty() {
        return Ok(props);
    }
    let mut xml = NsReader::from_str(text);
    xml.config_mut().expand_empty_elements = true;
    let mut depth = 0;
    let mut seen = false;
    let mut mode = false;
    loop {
        let (ns, event) = xml.read_resolved_event().map_err(|_| malformed())?;
        match event {
            Event::Start(e) => {
                let ns = match ns {
                    ResolveResult::Bound(n) => n.0,
                    ResolveResult::Unbound => "",
                    _ => return Err(malformed()),
                };
                let local = e.local_name();
                let name = local.as_ref();
                match depth {
                    0 if !seen && ns == DAV && name == "propfind" => seen = true,
                    1 if !mode && ns == DAV => {
                        mode = true;
                        match name {
                            "allprop" => (),
                            "propname" => props.names_only = true,
                            "prop" => props.selected = Some(vec![]),
                            _ => return Err(malformed()),
                        }
                    }
                    2 if props.selected.is_some() => {
                        let fields = props.selected.as_mut().ok_or_else(malformed)?;
                        if fields.len() >= 64
                            || name.len() > 128
                            || ns.len() > 512
                            || !name
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || b"-._".contains(&c))
                            || !name
                                .as_bytes()
                                .first()
                                .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
                        {
                            return Err(malformed());
                        }
                        fields.push((ns.into(), name.into()));
                    }
                    _ => return Err(malformed()),
                }
                depth += 1;
            }
            Event::End(_) if depth > 0 => depth -= 1,
            Event::Eof if depth == 0 && mode => return Ok(props),
            Event::Comment(_) | Event::Decl(_) => (),
            Event::Text(t) if t.as_ref().trim().is_empty() => (),
            _ => return Err(malformed()),
        }
    }
}

fn propstat(xml: &mut String, content: &str, status: &str) {
    if !content.is_empty() {
        xml.push_str(&format!("<D:propstat><D:prop>{content}</D:prop><D:status>HTTP/1.1 {status}</D:status></D:propstat>"));
    }
}

impl Properties {
    fn append(
        &self,
        xml: &mut String,
        path: &str,
        modified: i64,
        file: Option<&m::Entry>,
    ) -> ApiResult<()> {
        let href = utf8_percent_encode(path, ESCAPE);
        let slash = if file.is_none() { "/" } else { "" };
        let name = path.rsplit('/').next().unwrap_or("");
        let mut values = BTreeMap::new();
        let display = name.replace(['\u{fffe}', '\u{ffff}'], "\u{fffd}");
        values.insert("displayname", escape(display).into_owned());
        values.insert("getlastmodified", date(modified));
        if let Some(e) = file {
            values.insert("resourcetype", String::new());
            values.insert("getcontenttype", "application/octet-stream".into());
            values.insert("getcontentlength", e.size.to_string());
            values.insert("getetag", format!("\"{}\"", e.sha256));
        } else {
            values.insert("resourcetype", "<D:collection/>".into());
        }
        xml.push_str(&format!("<D:response><D:href>{href}{slash}</D:href>"));
        let mut known = String::new();
        let mut missing = String::new();
        if let Some(selected) = &self.selected {
            for (ns, key) in selected {
                if ns == DAV
                    && let Some(value) = values.get(key.as_str())
                {
                    known.push_str(&format!("<D:{key}>{value}</D:{key}>"));
                } else {
                    missing.push_str(&format!("<{key} xmlns=\"{}\"/>", escape(ns.as_str())));
                }
            }
        } else {
            for (key, value) in values {
                if self.names_only {
                    known.push_str(&format!("<D:{key}/>"))
                } else {
                    known.push_str(&format!("<D:{key}>{value}</D:{key}>"))
                }
            }
        }
        if known.is_empty() && missing.is_empty() {
            xml.push_str("<D:propstat><D:prop/><D:status>HTTP/1.1 200 OK</D:status></D:propstat>");
        }
        propstat(xml, &known, "200 OK");
        propstat(xml, &missing, "404 Not Found");
        xml.push_str("</D:response>");
        if xml.len() > MAX_XML {
            return Err(too_many());
        }
        Ok(())
    }
}

fn too_many() -> ApiError {
    ApiError(
        StatusCode::INSUFFICIENT_STORAGE,
        "dav_listing_limit",
        "Directory listing exceeds WebDAV limits".into(),
    )
}

fn listing(
    db: &dyn Catalog,
    path: &str,
    slash: bool,
    children: bool,
    props: Properties,
) -> ApiResult<String> {
    let mut xml =
        String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">");
    match target(path)? {
        Target::Root => {
            props.append(&mut xml, path, 0, None)?;
            if children {
                let repos = db.repos()?;
                if repos.len() > MAX_CHILDREN {
                    return Err(too_many());
                }
                for repo in repos {
                    props.append(&mut xml, &format!("{path}/{}", repo.name), 0, None)?;
                }
            }
        }
        Target::Repo(repo) => {
            let (_, time) = pin(db, repo, None)?;
            props.append(&mut xml, path, time, None)?;
            if children {
                for name in ["latest", "versions"] {
                    props.append(&mut xml, &format!("{path}/{name}"), time, None)?;
                }
            }
        }
        Target::Versions(repo) => {
            let limit = if children { MAX_CHILDREN as u32 + 1 } else { 1 };
            let versions = db.versions(repo, None, limit)?;
            if versions.len() > MAX_CHILDREN {
                return Err(too_many());
            }
            props.append(
                &mut xml,
                path,
                versions.first().map_or(0, |v| v.created_at),
                None,
            )?;
            if children {
                for version in versions {
                    props.append(
                        &mut xml,
                        &format!("{path}/{}", version.version),
                        version.created_at,
                        None,
                    )?;
                }
            }
        }
        Target::Tree(repo, version, key) => {
            let (v, time) = pin(db, repo, version)?;
            if !children && key.is_empty() {
                props.append(&mut xml, path, time, None)?;
                xml.push_str("</D:multistatus>");
                return Ok(xml);
            }
            let snapshot = db.snapshot(repo, Some(v))?;
            let prefix = if key.is_empty() {
                String::new()
            } else {
                format!("{key}/")
            };
            let mut entries = BTreeMap::new();
            let mut exact = None;
            for e in &snapshot.files {
                if !slash && e.path == key {
                    exact = Some(e);
                    break;
                }
                if let Some(tail) = e.path.strip_prefix(&prefix) {
                    let (part, directory) = tail
                        .split_once('/')
                        .map_or((tail, false), |(part, _)| (part, true));
                    entries.insert((part, directory), (!directory).then_some(e));
                    if entries.len() > MAX_CHILDREN {
                        return Err(too_many());
                    }
                    if !children && slash {
                        break;
                    }
                }
            }
            if !key.is_empty() && exact.is_none() && entries.is_empty() {
                return Err(m::Error::NotFound.into());
            }
            props.append(&mut xml, path, time, exact)?;
            if children && exact.is_none() {
                for ((name, _), file) in entries {
                    props.append(&mut xml, &format!("{path}/{name}"), time, file)?;
                }
            }
        }
    }
    xml.push_str("</D:multistatus>");
    Ok(xml)
}

async fn download(s: &Service, path: String, mut headers: HeaderMap) -> ApiResult<Response> {
    let (entry, time) = s
        .query(move |db| {
            let Target::Tree(repo, version, key) = target(&path)? else {
                return Err(m::Error::NotFound);
            };
            let (v, time) = pin(db, repo, version)?;
            Ok((db.file(repo, Some(v), key)?, time))
        })
        .await?;
    let modified = date(time);
    let etag = format!("\"{}\"", entry.sha256);
    if headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.split(',').any(|t| t.trim() == "*" || t.trim() == etag))
    {
        return Ok(StatusCode::PRECONDITION_FAILED.into_response());
    }
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',').any(|t| {
                let t = t.trim();
                t == "*" || t.trim_start_matches("W/") == etag
            })
        })
    {
        return Ok((
            StatusCode::NOT_MODIFIED,
            [(header::ETAG, etag), (header::LAST_MODIFIED, modified)],
        )
            .into_response());
    }
    if headers
        .remove(header::IF_RANGE)
        .is_some_and(|v| v != etag.as_str() && v != modified.as_str())
    {
        headers.remove(header::RANGE);
    }
    let mut response = files::send(&s.store, &s.remote, entry, &headers).await?;
    response.headers_mut().insert(
        header::LAST_MODIFIED,
        HeaderValue::from_str(&modified).map_err(internal)?,
    );
    Ok(response)
}

async fn route(app: App, req: Request) -> ApiResult<Response> {
    let s = app.service(auth::protocol_actor(&app, &req)?);
    s.query(|db| db.me().map(drop)).await?;
    let path = decode(req.uri().path())?;
    let slash = req.uri().path().ends_with('/');
    match req.method().as_str() {
        "GET" | "HEAD" if !slash => download(&s, path, req.into_parts().0.headers).await,
        "OPTIONS" => Ok((StatusCode::OK, [(header::ALLOW, ALLOW)]).into_response()),
        "PROPFIND" => {
            let children = match req.headers().get("depth").and_then(|v| v.to_str().ok()) {
                Some("0") => false,
                Some("1") => true,
                None | Some("infinity") => {
                    return Ok((
                        StatusCode::FORBIDDEN,
                        [(header::CONTENT_TYPE, "application/xml")],
                        "<D:error xmlns:D=\"DAV:\"><D:propfind-finite-depth/></D:error>",
                    )
                        .into_response());
                }
                _ => return Err(bad("Expected Depth 0 or 1")),
            };
            let body = to_bytes(req.into_body(), 64 << 10)
                .await
                .map_err(|_| bad("Expected a PROPFIND body of at most 64 KiB"))?;
            let props = properties(&body)?;
            let xml = tokio::task::spawn_blocking(move || {
                listing(s.db.as_ref(), &path, slash, children, props)
            })
            .await
            .map_err(internal)??;
            Ok((
                StatusCode::MULTI_STATUS,
                [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
                xml,
            )
                .into_response())
        }
        _ => Ok((StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, ALLOW)]).into_response()),
    }
}

pub(super) async fn dispatch(State(app): State<App>, req: Request) -> Response {
    let head = req.method() == Method::HEAD;
    let mut response = route(app, req)
        .await
        .unwrap_or_else(IntoResponse::into_response);
    let status = response.status();
    let headers = response.headers_mut();
    headers.insert("dav", HeaderValue::from_static("1"));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"pkgpod\""),
        );
    }
    if head {
        *response.body_mut() = Body::empty()
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_name_round_trips() {
        let path = "/dav/demo/versions/2/%EC%95%88%EB%85%95%20%2B%20%26%25";
        let decoded = decode(path).ok().unwrap();
        assert_eq!(
            target(&decoded).unwrap(),
            Target::Tree("demo", Some(2), "안녕 + &%")
        );
        let mut xml = String::new();
        assert!(
            Properties::default()
                .append(&mut xml, &decoded, 0, None)
                .is_ok()
        );
        assert!(xml.contains(&format!("<D:href>{path}/</D:href>")));
        assert!(xml.contains("안녕 + &amp;%"));
    }

    #[test]
    fn property_names_and_namespace_selection() {
        let props = properties(br#"<propfind xmlns="DAV:"><propname/></propfind>"#)
            .ok()
            .unwrap();
        let mut xml = String::new();
        assert!(props.append(&mut xml, "/dav", 0, None).is_ok());
        assert!(xml.contains("<D:resourcetype/>"));
        assert!(!xml.contains("<D:collection/>"));
        let query=br#"<d:propfind xmlns:d="DAV:"><d:prop><d:displayname/><p:displayname xmlns:p="urn:example"/></d:prop></d:propfind>"#;
        let props = properties(query).ok().unwrap();
        xml.clear();
        assert!(props.append(&mut xml, "/dav", 0, None).is_ok());
        assert!(xml.contains("404 Not Found"));
        assert!(xml.contains("<D:displayname>dav</D:displayname>"));
        assert!(!xml.contains("getlastmodified"));
    }
}
