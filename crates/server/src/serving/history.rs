// SPDX-License-Identifier: AGPL-3.0-only

//! A hosted files repository's file versions as its tree serves them
//! ([`pkgpod_engine::history`]):
//!
//! - `<path>?version=<v>`: a version, by its number or a date
//!   (YYYYMMDD); `<path>?versions`: a page of them;
//! - a version's download name in its file's directory, where no file
//!   is at that path: the newest version so named (an old dated
//!   address of a file now kept as versions);
//! - `<path>.sha256`, where no file is at that path: `<sha256>  <name>`
//!   of the file (or version, or address) `<path>` names; a directory's
//!   `SHA256SUMS`, where no file is: its files' sums, by their names in
//!   it;
//! - a file served with a download name of its own, and every version,
//!   says it as `Content-Disposition: attachment`;
//! - a file, and every version, is served with the metadata its upload
//!   gave it ([`pkgpod_files::object_meta`]): its Content-Type,
//!   Cache-Control and `X-Pkgpod-Meta-<key>` headers.
//!
//! A file at the path always comes first: these answer only what the
//! tree does not hold. Through a group, a file another member has
//! comes first too ([`FilesOnly`]).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pkgpod_base::Digest;
use pkgpod_engine::history::name_of;
use pkgpod_engine::tree::Entry;
use pkgpod_engine::{FileVersion, Kind, RepoInfo, Version};
use pkgpod_proto::cache::{self, Class};
use serde_json::Value;

use crate::serving::{LISTING_CSP, html, human, percent_encode, query_params, status};
use crate::{App, Error};

/// Whether repository `r`'s tree keeps versions of files: a hosted
/// files repository's.
pub(crate) fn applies(app: &App, r: &RepoInfo) -> bool {
    r.kind == Kind::Hosted && app.registry.tree(&r.format).plain
}

/// Runs `f` off the async threads.
async fn off<T: Send + 'static>(
    app: &Arc<App>,
    f: impl FnOnce(&App) -> pkgpod_engine::Result<T> + Send + 'static,
) -> Result<T, Error> {
    let app = app.clone();
    Ok(pkgpod_proto::client::spawn_blocking(move || f(&app)).await??)
}

/// What a query asks of a file's versions.
pub(crate) enum Ask {
    /// `?versions`: the page of them.
    Page,
    /// `?version=<v>`: one.
    One(String),
}

/// Marks a request a group asks of a member for a file its tree holds
/// alone: where none is, [`missing`] answers 404, making nothing. The
/// group asks every member so before any makes an answer, so a later
/// member's file of a name is not shadowed by an earlier one's sum,
/// SHA256SUMS or version's address of the same name.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FilesOnly;

/// What `query` asks of the versions of a file, if anything.
pub(crate) fn asks(query: &str) -> Option<Ask> {
    let q = query_params(query);
    if q.get("versions").is_some() {
        return Some(Ask::Page);
    }
    q.get("version")
        .and_then(Value::as_str)
        .map(|v| Ask::One(v.to_string()))
}

/// The answer to `ask` of the file at `rel` of `r`.
pub(crate) async fn asked(
    app: &Arc<App>,
    r: &RepoInfo,
    rel: &str,
    ask: Ask,
    req: Request,
) -> Response {
    let head = req.method() == Method::HEAD;
    let (r2, path) = (r.clone(), rel.to_string());
    let v = match ask {
        Ask::One(v) => v,
        Ask::Page => {
            return match off(app, move |app| app.engine.file_history(&r2, &path)).await {
                Ok(all) if !all.is_empty() => versions_page(rel, &all, head),
                Ok(_) => status(StatusCode::NOT_FOUND),
                Err(e) => e.into_response(),
            };
        }
    };
    // The version of the file at `rel`; else, for `<file>.sha256`, the
    // sum of the file's.
    let base = rel
        .strip_suffix(".sha256")
        .filter(|b| !b.is_empty() && !b.ends_with('/'))
        .map(str::to_string);
    let found = off(app, move |app| {
        if let Some(fv) = app.engine.file_version(&r2, &path, &v)? {
            return Ok(Some((fv, false)));
        }
        Ok(match base {
            Some(b) => app.engine.file_version(&r2, &b, &v)?.map(|fv| (fv, true)),
            None => None,
        })
    })
    .await;
    match found {
        Ok(Some((fv, false))) => serve_version(app, r, &fv, req).await,
        Ok(Some((fv, true))) => sum(&fv.sha256, &fv.name, head),
        Ok(None) => status(StatusCode::NOT_FOUND),
        Err(e) => e.into_response(),
    }
}

/// What the tree of `version` does not hold at `rel`: an address of a
/// version, a `.sha256`, a `SHA256SUMS`, else a 404.
pub(crate) async fn missing(
    app: &Arc<App>,
    r: &RepoInfo,
    version: &Version,
    rel: &str,
    req: Request,
) -> Response {
    if req.extensions().get::<FilesOnly>().is_some() {
        return status(StatusCode::NOT_FOUND);
    }
    let head = req.method() == Method::HEAD;
    let objs = app.engine.objects();
    let root = version.served();
    let (dir, name) = match rel.rsplit_once('/') {
        Some((d, n)) => (d.to_string(), n.to_string()),
        None => (String::new(), rel.to_string()),
    };
    if name.is_empty() {
        return status(StatusCode::NOT_FOUND);
    }
    // A file of the directory, or a version of one, by its download
    // name.
    match named(app, r, &root, &dir, &name).await {
        Ok(Some(Named::Now(path, Entry::Blob { sha256, meta, .. }))) => {
            let fv = FileVersion {
                seq: 0,
                name: name_of(&path, &meta),
                date: String::new(),
                path,
                sha256,
                size: 0,
                added: 0,
                meta,
                current: true,
            };
            return serve_version(app, r, &fv, req).await;
        }
        Ok(Some(Named::Was(fv))) => return serve_version(app, r, &fv, req).await,
        Ok(_) => {}
        Err(e) => return e.into_response(),
    }
    // The sum of a file, or of a version by its address.
    if let Some(base) = name.strip_suffix(".sha256").filter(|b| !b.is_empty()) {
        let bpath = join(&dir, base);
        match crate::serving::resolve_links(objs, &root, &bpath) {
            Ok(Some(Entry::Blob { sha256, meta, .. })) => {
                let n = meta
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|n| !n.is_empty())
                    .unwrap_or(base);
                return sum(&sha256, n, head);
            }
            Ok(Some(_)) => return status(StatusCode::NOT_FOUND),
            Ok(None) => {}
            Err(e) => return Error::from(e).into_response(),
        }
        match named(app, r, &root, &dir, base).await {
            Ok(Some(Named::Now(path, Entry::Blob { sha256, meta, .. }))) => {
                return sum(&sha256, &name_of(&path, &meta), head);
            }
            Ok(Some(Named::Was(fv))) => return sum(&fv.sha256, &fv.name, head),
            Ok(_) => {}
            Err(e) => return e.into_response(),
        }
    }
    if name == "SHA256SUMS"
        && let Some(t) = dir_tree(objs, &root, &dir)
    {
        let mut out = String::new();
        for (n, e) in t.iter() {
            let e = match e {
                Entry::Ref { .. } => {
                    match crate::serving::resolve_links(objs, &root, &join(&dir, n)) {
                        Ok(Some(e)) => e,
                        _ => continue,
                    }
                }
                e => e.clone(),
            };
            if let Entry::Blob { sha256, .. } = e {
                out.push_str(&format!("{}  {n}\n", sha256.hex()));
            }
        }
        return text(out, head);
    }
    status(StatusCode::NOT_FOUND)
}

/// What a download name in a directory names.
enum Named {
    /// A file there now, by the download name it was given.
    Now(String, Entry),
    /// A version of a file there.
    Was(FileVersion),
}

/// The file of directory `dir` (of the tree `root`) whose download name
/// is `name`, else the newest version so named of one of its files.
async fn named(
    app: &Arc<App>,
    r: &RepoInfo,
    root: &Digest,
    dir: &str,
    name: &str,
) -> Result<Option<Named>, Error> {
    if let Some(t) = dir_tree(app.engine.objects(), root, dir) {
        for (n, e) in t.iter() {
            if let Entry::Blob { meta, .. } = e
                && meta.get("name").and_then(Value::as_str) == Some(name)
            {
                return Ok(Some(Named::Now(join(dir, n), e.clone())));
            }
        }
    }
    let (r2, d2, n2) = (r.clone(), dir.to_string(), name.to_string());
    let fv = off(app, move |app| app.engine.file_alias(&r2, &d2, &n2)).await?;
    Ok(fv.map(Named::Was))
}

/// Directory `dir` of the tree `root`, its links followed.
fn dir_tree(
    objs: &pkgpod_engine::Objects,
    root: &Digest,
    dir: &str,
) -> Option<Arc<pkgpod_engine::tree::Tree>> {
    if dir.is_empty() {
        return objs.get(root).ok();
    }
    match crate::serving::resolve_links(objs, root, dir) {
        Ok(Some(Entry::Dir { id })) => objs.get(&id).ok(),
        _ => None,
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

/// Version `fv` of a file of `r`, by its own name to the client: with
/// its ETag (its sha256) and modification time, ranges and conditions
/// as for any file, and its download name as Content-Disposition.
async fn serve_version(app: &Arc<App>, r: &RepoInfo, fv: &FileVersion, req: Request) -> Response {
    let file = r.store().path(&fv.sha256);
    let mut resp = crate::serving::serve_counted(
        app,
        r,
        &fv.path,
        &file,
        &fv.sha256,
        &fv.name,
        fv.mtime(),
        req,
    )
    .await;
    disposition(&mut resp, &fv.name);
    object_headers(&mut resp, &fv.meta);
    resp
}

/// What the entry of the file at `rel` (`meta`, its metadata) says of
/// its answer: its download name as Content-Disposition, where it has
/// one of its own, and its [`object_headers`].
pub(crate) fn file_headers(resp: &mut Response, rel: &str, meta: &Value) {
    if let Some(n) = meta.get("name").and_then(Value::as_str)
        && !n.is_empty()
        && Some(n) != rel.rsplit('/').next()
    {
        disposition(resp, n);
    }
    object_headers(resp, meta);
}

/// The prefix of the headers that say a file's own metadata.
pub(crate) const META_HEADER: &str = "x-pkgpod-meta-";

/// The metadata an upload gave a file (`meta`, its entry's) on its
/// answer: its Content-Type and its `X-Pkgpod-Meta-<key>` headers on a
/// 2xx, its Cache-Control on a 304 too (a cache takes the 304's in
/// place of what it kept).
fn object_headers(resp: &mut Response, meta: &Value) {
    let st = resp.status();
    if !st.is_success() && st != StatusCode::NOT_MODIFIED {
        return;
    }
    let text = |k: &str| {
        meta.get(k)
            .and_then(Value::as_str)
            .and_then(|v| HeaderValue::from_str(v).ok())
    };
    let h = resp.headers_mut();
    if let Some(v) = text("cache_control") {
        h.insert(header::CACHE_CONTROL, v);
    }
    if !st.is_success() {
        return;
    }
    if let Some(v) = text("content_type") {
        h.insert(header::CONTENT_TYPE, v);
    }
    for (k, v) in meta
        .get("meta")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if let (Ok(n), Some(Ok(v))) = (
            HeaderName::from_bytes(format!("{META_HEADER}{k}").as_bytes()),
            v.as_str().map(HeaderValue::from_str),
        ) {
            h.insert(n, v);
        }
    }
}

/// A file's metadata as a listing shows it: its Content-Type and its
/// own keys (`board=acme`).
pub(crate) fn meta_line(meta: &Value) -> String {
    pkgpod_files::meta_params(meta)
        .into_iter()
        .filter(|(k, _)| k != "cache_control")
        .map(|(k, v)| match k.strip_prefix(pkgpod_files::META) {
            Some(k) => format!("{k}={v}"),
            None => v,
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

/// `Content-Disposition: attachment` with `name`, on a file's answer:
/// as a quoted ASCII name (other characters, quotes and backslashes as
/// `_`) and as UTF-8 (RFC 6266).
fn disposition(resp: &mut Response, name: &str) {
    if !resp.status().is_success() {
        return;
    }
    let ascii: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && c != '"' && c != '\\' || c == ' ' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut utf8 = String::new();
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&b) {
            utf8.push(b as char);
        } else {
            utf8.push_str(&format!("%{b:02X}"));
        }
    }
    let v = format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{utf8}");
    if let Ok(v) = HeaderValue::from_str(&v) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, v);
    }
}

/// `<sha256>  <name>`, as sha256sum writes it.
fn sum(d: &Digest, name: &str, head: bool) -> Response {
    text(format!("{}  {name}\n", d.hex()), head)
}

/// A text the server makes, revalidated.
fn text(body: String, head: bool) -> Response {
    let len = body.len();
    let mut r = (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        if head {
            Body::empty()
        } else {
            Body::from(body)
        },
    )
        .into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    cache::set(h, Class::Index, StatusCode::OK);
    r
}

/// What a directory's listing says of a file beside its name.
#[derive(Debug, Default, Clone, PartialEq)]
pub(crate) struct Note {
    /// How many versions it has (linked where more than one).
    pub(crate) versions: i64,
    /// Its metadata ([`meta_line`]).
    pub(crate) meta: String,
}

/// What the listing of directory `dir` (`t`) of `r` says beside its
/// files' names, by their names: how many versions each has, and its
/// metadata.
pub(crate) async fn notes(
    app: &Arc<App>,
    r: &RepoInfo,
    dir: &str,
    t: &pkgpod_engine::tree::Tree,
) -> BTreeMap<String, Note> {
    let (r2, d2) = (r.clone(), dir.to_string());
    let counts = off(app, move |app| app.engine.history_counts(&r2, &d2))
        .await
        .unwrap_or_default();
    let mut out: BTreeMap<String, Note> = counts
        .into_iter()
        .map(|(n, versions)| {
            let note = Note {
                versions,
                ..Note::default()
            };
            (n, note)
        })
        .collect();
    for (n, e) in t.iter() {
        if let Entry::Blob { meta, .. } = e {
            let line = meta_line(meta);
            if !line.is_empty() {
                out.entry(n.clone()).or_default().meta = line;
            }
        }
    }
    out
}

/// The page of the versions of the file at `rel`, newest first: each
/// linked by its number, with its download name, date, size, when it
/// came in, its metadata (as the upload parameters that gave it) and
/// its sha256.
fn versions_page(rel: &str, all: &[FileVersion], head: bool) -> Response {
    let file = rel.rsplit('/').next().unwrap_or(rel);
    let mut rows = String::new();
    for v in all {
        rows.push_str(&format!(
            "<tr><td class=\"num\"><a href=\"?version={seq}\">{seq}</a></td><td><a href=\"?version={seq}\">{name}</a>{now}</td><td>{date}</td><td class=\"num\">{size}</td><td>{added}</td><td>{meta}</td><td><code>{sha}</code></td></tr>\n",
            seq = v.seq,
            name = html(&v.name),
            now = if v.current { " <em>(current)</em>" } else { "" },
            date = html(&v.date),
            size = human(v.size),
            added = pkgpod_engine::history::day_of(v.added),
            meta = html(
                &pkgpod_files::meta_params(&v.meta)
                    .into_iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            sha = v.sha256.hex(),
        ));
    }
    let page = format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}: versions</title>
<style>
:root {{ color-scheme: light dark; --fg:#1d2433; --muted:#667085; --line:#e4e7ec; --bg:#fff; --link:#1d4ed8; }}
@media (prefers-color-scheme: dark) {{ :root {{ --fg:#e6e8ec; --muted:#98a2b3; --line:#2a313c; --bg:#11151b; --link:#7aa2ff; }} }}
body {{ margin:0; padding:1.2rem 1.5rem; font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; color:var(--fg); background:var(--bg); }}
h1 {{ font-size:1.25rem; font-weight:600; overflow-wrap:anywhere; }}
table {{ border-collapse:collapse; }} th, td {{ text-align:left; padding:.45rem .6rem; border-bottom:1px solid var(--line); }}
th {{ font-size:12px; text-transform:uppercase; color:var(--muted); }}
a {{ color:var(--link); text-decoration:none; }} em, .meta {{ color:var(--muted); }}
.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
code {{ font:12px ui-monospace,SFMono-Regular,Menlo,monospace; overflow-wrap:anywhere; }}
</style></head>
<body><h1>{title}</h1><div class="meta">{n} version{s}, newest first · <a href="./">the directory</a></div>
<table><thead><tr><th class="num">Version</th><th>Name</th><th>Date</th><th class="num">Size</th><th>Added</th><th>Metadata</th><th>SHA-256</th></tr></thead>
<tbody>
{rows}</tbody></table></body></html>
"#,
        title = html(file),
        n = all.len(),
        s = if all.len() == 1 { "" } else { "s" },
    );
    let len = page.len();
    let mut r = (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_SECURITY_POLICY, LISTING_CSP),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        if head {
            Body::empty()
        } else {
            Body::from(page)
        },
    )
        .into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    cache::set(h, Class::Index, StatusCode::OK);
    r
}

/// The link a listing gives a file with versions: its page.
pub(crate) fn versions_href(name: &str) -> String {
    format!("{}?versions", percent_encode(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_disposition_says_the_name_safely() {
        let mut r = StatusCode::OK.into_response();
        disposition(&mut r, "hello-20261201.img.xz");
        assert_eq!(
            r.headers()[header::CONTENT_DISPOSITION],
            "attachment; filename=\"hello-20261201.img.xz\"; filename*=UTF-8''hello-20261201.img.xz"
        );
        let mut r = StatusCode::OK.into_response();
        disposition(&mut r, "a \"b\"\\ç.txt");
        assert_eq!(
            r.headers()[header::CONTENT_DISPOSITION],
            "attachment; filename=\"a _b___.txt\"; filename*=UTF-8''a%20%22b%22%5C%C3%A7.txt"
        );
        let mut r = StatusCode::NOT_MODIFIED.into_response();
        disposition(&mut r, "x");
        assert!(r.headers().get(header::CONTENT_DISPOSITION).is_none());
        let mut r = StatusCode::OK.into_response();
        file_headers(&mut r, "d/x.img", &serde_json::json!({"name": "x.img"}));
        assert!(r.headers().get(header::CONTENT_DISPOSITION).is_none());
    }

    /// A file's metadata goes on its answers: all of it on a 2xx, its
    /// Cache-Control alone on a 304, none on an error.
    #[test]
    fn meta_goes_on_a_file_s_answers() {
        let meta = serde_json::json!({
            "mtime": 1,
            "content_type": "application/x-xz",
            "cache_control": "max-age=60",
            "meta": {"board": "acme-1", "os": "noble"},
        });
        let answer = |st: StatusCode| {
            let mut r = st.into_response();
            r.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            file_headers(&mut r, "d/hello.img.xz", &meta);
            let h = r.headers().clone();
            let get = |k: &str| h.get(k).map(|v| v.to_str().unwrap().to_string());
            (
                get("content-type"),
                get("cache-control"),
                get("x-pkgpod-meta-board"),
                get("x-pkgpod-meta-os"),
            )
        };
        let all = (
            Some("application/x-xz".to_string()),
            Some("max-age=60".to_string()),
            Some("acme-1".to_string()),
            Some("noble".to_string()),
        );
        assert_eq!(answer(StatusCode::OK), all);
        assert_eq!(answer(StatusCode::PARTIAL_CONTENT), all);
        assert_eq!(
            answer(StatusCode::NOT_MODIFIED),
            (None, Some("max-age=60".into()), None, None)
        );
        assert_eq!(
            answer(StatusCode::INTERNAL_SERVER_ERROR),
            (None, Some("no-cache".into()), None, None)
        );
        assert_eq!(
            meta_line(&meta),
            "application/x-xz · board=acme-1 · os=noble"
        );
        assert_eq!(meta_line(&serde_json::json!({"mtime": 1})), "");
    }
}
