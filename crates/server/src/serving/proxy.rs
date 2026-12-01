// SPDX-License-Identifier: AGPL-3.0-only

//! Proxy repositories: a public (or other) registry's packages fetched
//! when asked for, and kept.
//!
//! Each format says what a request is: a file (an artifact, the same
//! for good once published: kept until evicted, by hand or for the size
//! limit, unless pinned) or metadata (what changes upstream, as a
//! module's version list: asked for again when older than
//! `metadata_minutes`, with the validators it came with, and served as
//! it was while the upstream is not there). Metadata is asked of the
//! upstream, at paths under its base; a file may come from where that
//! metadata says (npm's tarball URLs, cargo's `dl`, pypi's file links,
//! on any http(s) host), checked against the digest it gives. Names in
//! `exclude` are never asked for, so the names of your own packages are
//! not looked up in a public registry. Downloads count by package and
//! version, as for hosted repositories.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pkgpod_base::Digest;
use pkgpod_engine::RepoInfo;
use pkgpod_engine::cache::{CacheKind, CacheRow};
use pkgpod_proto::rules::{Doc, Made, ProxyCx, ProxyRules};
use serde_json::{Value, json};

use crate::serving::{At, percent_encode, status};
use crate::{App, Error, Result, Served};

/// Formats whose proxies are served, in the order a refusal names them:
/// which they are is the registry's (`Format::proxy`), and a test holds
/// the two the same.
pub const LISTED: &[&str] = &["go", "maven", "npm", "pypi", "cargo", "oci", "files"];

/// Largest file fetched.
pub const MAX_FILE: u64 = 4 << 30;

pub use pkgpod_proto::rules::{Asked, Expect};

/// The rules format `format` gives for its proxies, if it gives them
/// itself: else this module's own for it answer.
fn rules(format: &str) -> Option<&'static dyn ProxyRules> {
    crate::registry::get().proxy_rules(format)
}

/// What to ask the upstream for a document in (pypi's JSON).
fn accept(format: &str, a: &Asked) -> Option<&'static str> {
    if let Some(rules) = rules(format) {
        return rules.accept(a);
    }
    (format == "pypi" && a.kind == CacheKind::Meta).then_some("application/vnd.pypi.simple.v1+json")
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

fn joined(rel: &[String]) -> String {
    rel.iter()
        .map(|s| percent_encode(s))
        .collect::<Vec<_>>()
        .join("/")
}

/// `path` (a name's, decoded, as `index_file` or a group puts it
/// together) with each segment encoded as [`joined`] encodes a
/// request's: the same cache path as the request for it, and no byte of
/// the name raw in the upstream's URL (a newline the URL would drop, a
/// '?' or '#' that would cut it, a '%' read again).
fn encoded(path: &str) -> String {
    path.split('/')
        .map(percent_encode)
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether `segs`, a go path's part before `@v` or `@latest`, name a
/// module: some, and none a label. A module path holds no '@', so
/// `@first/<module>` (or a label at any other place) names none, and is
/// asked of no member and no upstream.
pub(crate) fn go_module<S: AsRef<str>>(segs: &[S]) -> bool {
    !segs.is_empty() && !segs.iter().any(|s| s.as_ref().starts_with('@'))
}

/// Go's module proxy protocol: `<module>/@v/list`, `<module>/@latest`
/// (metadata), `<module>/@v/<version>.info|.mod|.zip` (files).
fn go(rel: &[String]) -> Option<Asked> {
    let at = rel.iter().position(|s| s == "@v" || s == "@latest")?;
    if !go_module(&rel[..at]) {
        return None;
    }
    let name = rel[..at].join("/");
    let path = joined(rel);
    match &rel[at..] {
        [l] if l == "@latest" => Some(Asked {
            path,
            kind: CacheKind::Meta,
            name,
            version: String::new(),
            count: false,
            url: None,
            expect: None,
        }),
        [v, l] if v == "@v" && l == "list" => Some(Asked {
            path,
            kind: CacheKind::Meta,
            name,
            version: String::new(),
            count: false,
            url: None,
            expect: None,
        }),
        [v, f] if v == "@v" => {
            let (ver, ext) = f.rsplit_once('.')?;
            if !matches!(ext, "info" | "mod" | "zip") || !ver.starts_with('v') {
                return None;
            }
            Some(Asked {
                path,
                kind: CacheKind::File,
                name,
                version: ver.to_string(),
                count: ext == "zip",
                url: None,
                expect: None,
            })
        }
        _ => None,
    }
}

const CHECKSUMS: &[&str] = &[".sha1", ".md5", ".sha256", ".sha512", ".asc"];

/// Maven's layout: `<group>/<artifact>/maven-metadata.xml` and what a
/// SNAPSHOT directory holds change (metadata); a release's files do not.
/// The name is `groupId:artifactId`.
fn maven(rel: &[String]) -> Option<Asked> {
    let (file, dirs) = rel.split_last()?;
    if dirs.len() < 2 || file.starts_with('.') {
        return None;
    }
    let path = joined(rel);
    let bare = CHECKSUMS
        .iter()
        .find_map(|c| file.strip_suffix(c))
        .unwrap_or(file);
    if bare == "maven-metadata.xml" {
        let mut d = dirs.to_vec();
        if d.last().is_some_and(|v| v.ends_with("-SNAPSHOT")) {
            d.pop();
        }
        let (artifact, group) = d.split_last()?;
        return Some(Asked {
            path,
            kind: CacheKind::Meta,
            name: format!("{}:{artifact}", group.join(".")),
            version: String::new(),
            count: false,
            url: None,
            expect: None,
        });
    }
    let [group @ .., artifact, version] = dirs else {
        return None;
    };
    if group.is_empty() || !bare.starts_with(&format!("{artifact}-")) {
        return None;
    }
    let main = bare == format!("{artifact}-{version}.jar")
        || [".war", ".aar", ".ear"]
            .iter()
            .any(|e| bare == format!("{artifact}-{version}{e}"));
    Some(Asked {
        path,
        // A SNAPSHOT's files are replaced by later builds.
        kind: if version.ends_with("-SNAPSHOT") {
            CacheKind::Meta
        } else {
            CacheKind::File
        },
        name: format!("{}:{artifact}", group.join(".")),
        version: version.clone(),
        count: main && bare == file.as_str(),
        url: None,
        expect: None,
    })
}

/// An npm package name as a path segment (`@scope%2fname`).
fn npm_path(pkg: &str) -> String {
    percent_encode(pkg)
}

/// npm's registry: a package's document (metadata, its tarball URLs
/// made ours when served) and its tarballs (files, fetched from where
/// the document says). A lone scope (`@first`) names no package, nor
/// does npm's own `-`: nothing to ask the upstream for.
fn npm(rel: &[String]) -> Option<Asked> {
    let (pkg, rest) = match rel {
        [s, n, rest @ ..] if s.starts_with('@') => (format!("{s}/{n}"), rest),
        [n, rest @ ..] if !n.starts_with(['-', '@']) => (n.clone(), rest),
        _ => return None,
    };
    match rest {
        [] => Some(Asked {
            path: npm_path(&pkg),
            kind: CacheKind::Meta,
            name: pkg,
            version: String::new(),
            count: false,
            url: None,
            expect: None,
        }),
        [d, file] if d == "-" && file.ends_with(".tgz") => {
            let short = pkg.rsplit('/').next().unwrap_or(&pkg).to_string();
            let version = file
                .strip_prefix(&format!("{short}-"))
                .and_then(|v| v.strip_suffix(".tgz"))
                .unwrap_or("")
                .to_string();
            Some(Asked {
                path: format!("{}/-/{}", npm_path(&pkg), percent_encode(file)),
                kind: CacheKind::File,
                name: pkg,
                version,
                count: true,
                url: None,
                expect: None,
            })
        }
        _ => None,
    }
}

/// npm's `-/package/<name>/dist-tags` (a scoped name as `@scope/name`,
/// or `@scope%2fname`, which comes split the same): the segments of the
/// name, whose packument holds the tags.
fn npm_dist_tags(rel: &[String]) -> Option<&[String]> {
    match rel {
        [d, p, name @ .., t] if d == "-" && p == "package" && t == "dist-tags" => match name {
            [_] => Some(name),
            [s, _] if s.starts_with('@') => Some(name),
            _ => None,
        },
        _ => None,
    }
}

/// PyPI's simple API: a project's page (metadata, asked for upstream in
/// PEP 691 JSON; served as JSON or HTML, its files through here) and its
/// files (`files/<project>/<file>`, with PEP 658 `.metadata`). A name
/// that normalizes to nothing (`-`) names no project: it is not asked
/// for (its page would be the upstream index's `simple//`).
fn pypi(rel: &[String]) -> Option<Asked> {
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
            let n = pkgpod_pypi::dist::normalize(p);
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
            let n = pkgpod_pypi::dist::normalize(p);
            if n.is_empty() {
                return None;
            }
            let meta = file.ends_with(".metadata");
            let stem = file.trim_end_matches(".metadata");
            let version = stem
                .strip_suffix(".tar.gz")
                .or_else(|| stem.strip_suffix(".zip"))
                .and_then(|x| x.rsplit_once('-').map(|y| y.1))
                .or_else(|| stem.strip_suffix(".whl").and_then(|x| x.split('-').nth(1)))
                .unwrap_or("")
                .to_string();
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

/// Cargo's sparse index: a crate's index file (metadata, at the
/// upstream index's path) and its .crate (a file, from where the
/// upstream's config.json says, checked against the index's cksum).
/// A name that is not a crate name is neither: no index has it, and its
/// index file is not made (nor asked for).
fn cargo(rel: &[String]) -> Option<Asked> {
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
        [i, path @ ..] if i == "index" && !path.is_empty() => {
            let name = path.last()?.to_ascii_lowercase();
            if pkgpod_cargo::index_file(&name).as_deref() != Some(path.join("/").as_str()) {
                return None;
            }
            Some(a(
                format!("index/{}", joined(path)),
                CacheKind::Meta,
                name,
                String::new(),
                false,
            ))
        }
        [x, v1, c, name, ver, d]
            if x == "api" && v1 == "v1" && c == "crates" && d == "download" =>
        {
            pkgpod_cargo::check_name(name).ok()?;
            let name = name.to_ascii_lowercase();
            Some(a(
                format!(
                    "api/v1/crates/{}/{}/download",
                    percent_encode(&name),
                    percent_encode(ver)
                ),
                CacheKind::File,
                name,
                ver.clone(),
                true,
            ))
        }
        _ => None,
    }
}

/// What a request is, for a format.
pub fn classify(format: &str, rel: &[String]) -> Option<Asked> {
    if let Some(rules) = rules(format) {
        return rules.classify(rel);
    }
    match format {
        "go" => go(rel),
        "maven" => maven(rel),
        "npm" => npm(rel),
        "pypi" => pypi(rel),
        "cargo" => cargo(rel),
        "files" => files(rel),
        _ => None,
    }
}

/// A file server's file: kept, but asked for again (with its
/// validators) once older than `metadata_minutes`, as a file there may
/// be replaced under the same name (`latest/`).
fn files(rel: &[String]) -> Option<Asked> {
    if rel.is_empty() {
        return None;
    }
    let path = joined(rel);
    Some(Asked {
        name: path.clone(),
        path,
        kind: CacheKind::File,
        version: String::new(),
        count: true,
        url: None,
        expect: None,
    })
}

/// Before a file is fetched: where it is and what it must hash to, as
/// the upstream says (Maven: the `.sha1` beside it; npm: its package
/// document's tarball URL and integrity). False if the upstream has no
/// such file.
async fn prepare(app: &Arc<App>, r: &RepoInfo, up: &Upstream, a: &mut Asked) -> Result<bool> {
    if let Some(rules) = rules(&r.format) {
        // A file there already needs nothing from the upstream.
        if a.kind == CacheKind::File {
            let have = {
                let (app2, name, path) = (app.clone(), r.name.clone(), a.path.clone());
                tokio::task::spawn_blocking(move || app2.engine.cache_get(&name, &path))
                    .await
                    .map_err(|e| Error::Invalid(e.to_string()))??
            };
            if have.is_some_and(|h| h.kind == CacheKind::File) {
                return Ok(true);
            }
        }
        let cx = Cx { app, r, up };
        return rules.prepare(&cx, a).await.map_err(Error::Invalid);
    }
    if r.format == "pypi" && a.kind == CacheKind::Meta {
        // The upstream is an index (…/simple/): its project page.
        a.url = Some(format!("{}{}/", up.base, percent_encode(&a.name)));
        return Ok(true);
    }
    if r.format == "cargo" && a.kind == CacheKind::Meta {
        // The upstream is a sparse index: the file under it.
        a.url = Some(format!(
            "{}{}",
            up.base,
            a.path.trim_start_matches("index/")
        ));
        return Ok(true);
    }
    if a.kind != CacheKind::File {
        return Ok(true);
    }
    // A file there already needs nothing from the upstream.
    let have = {
        let (app2, name, path) = (app.clone(), r.name.clone(), a.path.clone());
        tokio::task::spawn_blocking(move || app2.engine.cache_get(&name, &path))
            .await
            .map_err(|e| Error::Invalid(e.to_string()))??
    };
    if have.is_some_and(|h| h.kind == CacheKind::File) {
        return Ok(true);
    }
    match r.format.as_str() {
        "maven" if !CHECKSUMS.iter().any(|c| a.path.ends_with(c)) => {
            let resp = client()
                .get(format!("{}{}.sha1", up.base, a.path))
                .send()
                .await;
            if let Ok(resp) = resp
                && resp.status().is_success()
                && let Ok(t) = resp.text().await
                && let Some(hex) = t.split_whitespace().next()
                && hex.len() == 40
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                a.expect = Some(Expect::Sha1(hex.to_ascii_lowercase()));
            }
            Ok(true)
        }
        "npm" => {
            // The cache key, not yet cached: what the document says.
            let have = {
                let (app2, name, path) = (app.clone(), r.name.clone(), a.path.clone());
                tokio::task::spawn_blocking(move || app2.engine.cache_get(&name, &path))
                    .await
                    .map_err(|e| Error::Invalid(e.to_string()))??
            };
            if have.is_some_and(|h| h.kind == CacheKind::File) {
                return Ok(true);
            }
            let doc = Asked {
                path: npm_path(&a.name),
                kind: CacheKind::Meta,
                name: a.name.clone(),
                version: String::new(),
                count: false,
                url: None,
                expect: None,
            };
            let Got::Row(row) = get(app, r, up, &doc).await? else {
                return Ok(false);
            };
            let Some(v) = read_json(r, &row).await else {
                return Ok(false);
            };
            let file = a.path.rsplit('/').next().unwrap_or("").to_string();
            let file = String::from_utf8_lossy(&crate::serving::percent_decode(&file)).into_owned();
            for (ver, m) in v["versions"].as_object().into_iter().flatten() {
                let Some(t) = m["dist"]["tarball"].as_str() else {
                    continue;
                };
                if t.rsplit('/').next() != Some(file.as_str())
                    || !(t.starts_with("https://") || t.starts_with("http://"))
                {
                    continue;
                }
                a.url = Some(t.to_string());
                a.version = ver.clone();
                a.expect = m["dist"]["integrity"]
                    .as_str()
                    .and_then(|i| i.strip_prefix("sha512-"))
                    .and_then(|b| {
                        use base64::Engine;
                        base64::engine::general_purpose::STANDARD.decode(b).ok()
                    })
                    .map(Expect::Sha512)
                    .or_else(|| {
                        m["dist"]["shasum"]
                            .as_str()
                            .map(|h| Expect::Sha1(h.to_ascii_lowercase()))
                    });
                return Ok(true);
            }
            Ok(false)
        }
        "cargo" => {
            let have = {
                let (app2, name, path) = (app.clone(), r.name.clone(), a.path.clone());
                tokio::task::spawn_blocking(move || app2.engine.cache_get(&name, &path))
                    .await
                    .map_err(|e| Error::Invalid(e.to_string()))??
            };
            if have.is_some_and(|h| h.kind == CacheKind::File) {
                return Ok(true);
            }
            let meta = |path: String, url: String| Asked {
                path,
                kind: CacheKind::Meta,
                name: a.name.clone(),
                version: String::new(),
                count: false,
                url: Some(url),
                expect: None,
            };
            // Where the upstream's crates are.
            let cfg = meta(
                "upstream/config.json".into(),
                format!("{}config.json", up.base),
            );
            let Got::Row(row) = get(app, r, up, &cfg).await? else {
                return Err(Error::Invalid(
                    "the upstream index has no config.json".into(),
                ));
            };
            let dl = read_json(r, &row)
                .await
                .and_then(|v| v["dl"].as_str().map(String::from))
                .ok_or_else(|| Error::Invalid("the upstream's config.json has no dl".into()))?;
            let Some(file) = pkgpod_cargo::index_file(&a.name) else {
                return Ok(false);
            };
            let at = encoded(&file);
            let idx = meta(format!("index/{at}"), format!("{}{at}", up.base));
            let Got::Row(row) = get(app, r, up, &idx).await? else {
                return Ok(false);
            };
            let Some(sha) = row.sha256 else {
                return Ok(false);
            };
            let text = tokio::fs::read_to_string(r.store().path(&sha))
                .await
                .unwrap_or_default();
            let line = text
                .lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .find(|l| l["vers"].as_str() == Some(a.version.as_str()));
            let Some(line) = line else {
                return Ok(false);
            };
            a.expect = line["cksum"]
                .as_str()
                .map(|h| Expect::Sha256(h.to_ascii_lowercase()));
            let cksum = line["cksum"].as_str().unwrap_or("");
            let url = cargo_dl(&dl, &file, &a.name, &a.version, cksum);
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                return Err(Error::Invalid(format!(
                    "the upstream's dl is not http(s): {dl}"
                )));
            }
            a.url = Some(url);
            Ok(true)
        }
        "pypi" => {
            let have = {
                let (app2, name, path) = (app.clone(), r.name.clone(), a.path.clone());
                tokio::task::spawn_blocking(move || app2.engine.cache_get(&name, &path))
                    .await
                    .map_err(|e| Error::Invalid(e.to_string()))??
            };
            if have.is_some_and(|h| h.kind == CacheKind::File) {
                return Ok(true);
            }
            let project = percent_encode(&a.name);
            let doc_url = format!("{}{project}/", up.base);
            let doc = Asked {
                path: format!("simple/{project}/"),
                kind: CacheKind::Meta,
                name: a.name.clone(),
                version: String::new(),
                count: false,
                url: Some(doc_url.clone()),
                expect: None,
            };
            let Got::Row(row) = get(app, r, up, &doc).await? else {
                return Ok(false);
            };
            let Some(v) = read_json(r, &row).await else {
                return Ok(false);
            };
            let file = a.path.rsplit('/').next().unwrap_or("").to_string();
            let file = String::from_utf8_lossy(&crate::serving::percent_decode(&file)).into_owned();
            let (want, meta) = match file.strip_suffix(".metadata") {
                Some(f) => (f.to_string(), true),
                None => (file.clone(), false),
            };
            for f in v["files"].as_array().into_iter().flatten() {
                if f["filename"].as_str() != Some(want.as_str()) {
                    continue;
                }
                let Some(u) = f["url"]
                    .as_str()
                    .and_then(|u| resolve(&doc_url, u.split('#').next().unwrap_or(u)))
                else {
                    return Ok(false);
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
                return Ok(true);
            }
            Ok(false)
        }
        _ => Ok(true),
    }
}

/// Where a crate's version is downloaded, as the upstream's config.json
/// says (`dl`): its markers filled, or `<dl>/<name>/<version>/download`.
/// `file` is the crate's index file, whose directory is its prefix.
/// What is filled in is encoded as every other path's segments are: a
/// '#' or '?' in a version does not cut the URL short.
fn cargo_dl(dl: &str, file: &str, name: &str, version: &str, cksum: &str) -> String {
    let markers = [
        "{crate}",
        "{version}",
        "{prefix}",
        "{lowerprefix}",
        "{sha256-checksum}",
    ];
    let (name, version) = (percent_encode(name), percent_encode(version));
    if markers.iter().any(|m| dl.contains(m)) {
        let prefix = encoded(file.rsplit_once('/').map_or("", |x| x.0));
        dl.replace("{crate}", &name)
            .replace("{version}", &version)
            .replace("{lowerprefix}", &prefix.to_ascii_lowercase())
            .replace("{prefix}", &prefix)
            .replace("{sha256-checksum}", &percent_encode(cksum))
    } else {
        format!("{}/{name}/{version}/download", dl.trim_end_matches('/'))
    }
}

/// What the rules of a proxy's format may ask of it: its upstream, and
/// the documents it keeps, read as for a request.
struct Cx<'a> {
    app: &'a Arc<App>,
    r: &'a RepoInfo,
    up: &'a Upstream,
}

impl ProxyCx for Cx<'_> {
    fn base(&self) -> &str {
        &self.up.base
    }

    fn doc<'b>(
        &'b self,
        a: &'b Asked,
    ) -> futures_util::future::BoxFuture<'b, std::result::Result<Option<Vec<u8>>, String>> {
        Box::pin(async move {
            let Got::Row(row) = get(self.app, self.r, self.up, a)
                .await
                .map_err(|e| e.to_string())?
            else {
                return Ok(None);
            };
            Ok(read_bytes(self.r, &row).await)
        })
    }
}

/// A cached document's bytes.
async fn read_bytes(r: &RepoInfo, row: &CacheRow) -> Option<Vec<u8>> {
    let p = r.store().path(row.sha256.as_ref()?);
    tokio::fs::read(p).await.ok()
}

/// A cached document, read as JSON.
async fn read_json(r: &RepoInfo, row: &CacheRow) -> Option<Value> {
    let p = r.store().path(row.sha256.as_ref()?);
    let b = tokio::fs::read(p).await.ok()?;
    serde_json::from_slice(&b).ok()
}

fn hash_file(p: &std::path::Path, e: &Expect) -> std::io::Result<bool> {
    use sha2::Digest as _;
    use std::io::Read;
    let mut f = std::fs::File::open(p)?;
    let mut buf = vec![0u8; 1 << 16];
    match e {
        Expect::Sha1(want) => {
            let mut h = sha1::Sha1::new();
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
            Ok(&got == want)
        }
        Expect::Sha256(want) => {
            let mut h = sha2::Sha256::new();
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
            Ok(&got == want)
        }
        Expect::Sha512(want) => {
            let mut h = sha2::Sha512::new();
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(h.finalize().as_slice() == want.as_slice())
        }
    }
}

/// The metadata that says whether the upstream has package `name`.
fn name_doc(format: &str, name: &str) -> Option<String> {
    if let Some(rules) = rules(format) {
        return rules.name_doc(name);
    }
    match format {
        "go" => {
            let segs: Vec<&str> = name.split('/').collect();
            go_module(&segs).then(|| {
                let path: Vec<String> = segs.iter().map(|s| percent_encode(s)).collect();
                format!("{}/@v/list", path.join("/"))
            })
        }
        // Groups name a Maven artifact by its directory.
        "maven" => Some(format!("{}/maven-metadata.xml", encoded(name))),
        "npm" => Some(npm_path(name)),
        // A name that normalizes to nothing names no project (its
        // page would be the upstream index's `simple//`).
        "pypi" => (!name.is_empty()).then(|| format!("simple/{}/", percent_encode(name))),
        // A name that is not a crate name has no index file to ask for.
        "cargo" => pkgpod_cargo::index_file(name).map(|f| format!("index/{}", encoded(&f))),
        _ => None,
    }
}

/// A proxy's settings.
#[derive(Clone)]
struct Upstream {
    base: String,
    ttl: i64,
    max: u64,
    exclude: Vec<String>,
}

impl Upstream {
    fn of(r: &RepoInfo) -> Result<Upstream> {
        let base = r.setting_str("upstream").trim().to_string();
        if !(base.starts_with("https://") || base.starts_with("http://")) {
            return Err(Error::Invalid(format!(
                "{}: its upstream is not an http(s) address",
                r.name
            )));
        }
        let n = |k: &str, d: i64| {
            r.settings
                .get(k)
                .and_then(Value::as_i64)
                .unwrap_or(d)
                .max(0)
        };
        Ok(Upstream {
            base: if base.ends_with('/') {
                base
            } else {
                format!("{base}/")
            },
            ttl: n("metadata_minutes", 30) * 60,
            max: (n("max_mib", 0) as u64) << 20,
            exclude: r.setting_list("exclude"),
        })
    }

    fn excluded(&self, name: &str) -> bool {
        self.exclude.iter().any(|p| match p.strip_suffix('*') {
            Some(pre) => name.starts_with(pre),
            None => name == p,
        })
    }
}

/// Checks a proxy's settings as they are set.
pub fn check_settings(format: &str, settings: &Value) -> Result<()> {
    if !crate::registry::get().proxy(format) {
        return Err(Error::Invalid(format!(
            "{format} repositories have no proxies (yet): {}",
            LISTED.join(", ")
        )));
    }
    if let Some(u) = settings.get("upstream").and_then(Value::as_str) {
        let u = u.trim();
        if format == "files" && u.is_empty() {
            // No public default: the file server is the user's choice.
            return Err(Error::Invalid(
                "a files proxy needs upstream: the file server's base URL (https://…/)".into(),
            ));
        }
        // A registry may be named by its host (docker.io, ghcr.io/team).
        if !u.is_empty() && !(format == "oci" && !u.contains("://")) {
            crate::routes::parse_upstream(u).map_err(Error::Invalid)?;
        }
    }
    Ok(())
}

fn client() -> &'static reqwest::Client {
    static C: OnceLock<reqwest::Client> = OnceLock::new();
    C.get_or_init(|| {
        reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(60))
            .user_agent(concat!("pkgpod/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("an HTTP client")
    })
}

/// How long the upstream is waited for when what it is asked for again
/// is kept: then the kept copy is served (shorter than clients' own
/// timeouts, pip's 15 s, and than the connect timeout).
const STALE_WAIT: Duration = Duration::from_secs(5);

/// For how long, after the upstream did not answer in time, what a
/// proxy keeps is served without asking it, so that not every request
/// waits during an outage (or until the late answer comes).
pub(crate) const QUIET_SECS: i64 = 60;

/// Proxies whose upstream did not answer in time, and until when. One
/// that ended is remembered for as long again, so that an upstream slow
/// for a while is told in the log once.
fn quiet() -> &'static Mutex<HashMap<String, i64>> {
    static Q: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    Q.get_or_init(Default::default)
}

/// Marks `name` in `marks` (names, and until when) until [`QUIET_SECS`]
/// from `now`: whether it was not marked, so that what goes on for a
/// while is told in the log once. Each time renews the mark, and one
/// that ended is remembered for as long again, as [`quiet`]'s are.
pub(crate) fn once_a_while(marks: &Mutex<HashMap<String, i64>>, name: &str, now: i64) -> bool {
    let mut m = marks.lock().unwrap();
    m.retain(|_, until| now < *until + QUIET_SECS);
    m.insert(name.to_string(), now + QUIET_SECS).is_none()
}

/// What proxies asked their upstream again for and still wait for,
/// after [`STALE_WAIT`]: by repository and path.
fn late() -> &'static Mutex<HashSet<(String, String)>> {
    static L: OnceLock<Mutex<HashSet<(String, String)>>> = OnceLock::new();
    L.get_or_init(Default::default)
}

/// Whether what proxy `repo` keeps at `path` is served without asking
/// its upstream: it did not answer in time a moment ago, or is still
/// answering an earlier request for it.
pub(crate) fn is_quiet(repo: &str, path: &str) -> bool {
    let now = pkgpod_base::now();
    quiet()
        .lock()
        .unwrap()
        .get(repo)
        .is_some_and(|until| now < *until)
        || late()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&(repo.to_string(), path.to_string()))
}

/// `f`, the upstream asked again for what proxy `repo` keeps at `path`,
/// run as a task of its own and waited for [`STALE_WAIT`] at most:
/// `None` when it did not answer in time. `repo` is then quiet for
/// [`QUIET_SECS`], and `f` goes on: `then` gets what it brings in that
/// time, to keep it in what is left of it (so a slow upstream still
/// renews what is kept), and says whether the upstream answered, which
/// ends the quiet.
pub(crate) async fn waited<T, F>(
    repo: &str,
    path: &str,
    f: impl std::future::Future<Output = T> + Send + 'static,
    then: impl FnOnce(T) -> F + Send + 'static,
) -> Option<T>
where
    T: Send + 'static,
    F: std::future::Future<Output = bool> + Send,
{
    let mut task = tokio::spawn(f);
    if let Ok(done) = tokio::time::timeout(STALE_WAIT, &mut task).await {
        return done.ok();
    }
    if once_a_while(quiet(), repo, pkgpod_base::now()) {
        tracing::warn!(
            "{repo}: the upstream did not answer in {} s; what is kept is served meanwhile",
            STALE_WAIT.as_secs()
        );
    }
    /// The path off [`late`] however the task ends.
    struct Late((String, String));
    impl Drop for Late {
        fn drop(&mut self) {
            late()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.0);
        }
    }
    let key = (repo.to_string(), path.to_string());
    if !late()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key.clone())
    {
        // Asked for by another request a moment before: that one keeps
        // what comes.
        task.abort();
        return None;
    }
    let (held, repo) = (Late(key), repo.to_string());
    tokio::spawn(async move {
        // The path is held while its answer is waited for and kept, a
        // minute at most (an image's fetch may take an hour to fail, a
        // large file's body as long to come): then it is asked again,
        // and what this one brings later is not kept, nor read on.
        let wait = Duration::from_secs(QUIET_SECS as u64);
        let stop = task.abort_handle();
        let answered = tokio::time::timeout(wait, async move {
            match task.await {
                Ok(v) => then(v).await,
                Err(_) => false,
            }
        })
        .await
        .unwrap_or_else(|_| {
            stop.abort();
            false
        });
        drop(held);
        if answered {
            // Slow, but there: asked again from now on.
            let now = pkgpod_base::now();
            if let Some(until) = quiet().lock().unwrap().get_mut(&repo) {
                *until = (*until).min(now);
            }
        }
    });
    None
}

/// Held while a fetched row is kept, and while a proxy's rows are
/// forgotten for another upstream: a fetch from the old one never
/// lands in between.
static KEEPING: Mutex<()> = Mutex::new(());

/// Keeps `row`, fetched for proxy `r` as it was when the fetch began,
/// unless its upstream changed since: what the old one sent late is
/// not kept once the new one is to be asked (it would be served from
/// then on). Nor is it kept over a row kept after `began`, when the
/// fetch began (given for one that may answer late): that one is what
/// a later request was sent, and an upstream may answer an earlier one
/// later, with older content (a node lagging behind a balancer).
/// Whether it was kept.
pub(crate) fn keep(app: &App, r: &RepoInfo, row: &CacheRow, began: Option<i64>) -> Result<bool> {
    let _k = KEEPING.lock().unwrap_or_else(|e| e.into_inner());
    if app.engine.repo(&r.name)?.setting_str("upstream") != r.setting_str("upstream")
        || kept_since(app, r, &row.path, began)?
    {
        return Ok(false);
    }
    app.engine.cache_put(&r.name, row)?;
    Ok(true)
}

/// Whether a row was kept at `path` after `began`, in a later second
/// (one of the same second may be the row the fetch was sent for: a
/// caller that knows it is not gives the second before).
fn kept_since(app: &App, r: &RepoInfo, path: &str, began: Option<i64>) -> Result<bool> {
    let Some(began) = began else {
        return Ok(false);
    };
    Ok(app
        .engine
        .cache_get(&r.name, path)?
        .is_some_and(|row| row.fetched > began))
}

/// What is kept at `path` is fresh again (the upstream said it had not
/// changed), unless a row was kept there after `began`, as for [`keep`].
fn renew(app: &App, r: &RepoInfo, path: &str, began: Option<i64>) -> Result<()> {
    let _k = KEEPING.lock().unwrap_or_else(|e| e.into_inner());
    if !kept_since(app, r, path, began)? {
        app.engine.cache_fresh(&r.name, path)?;
    }
    Ok(())
}

/// Forgets all a proxy keeps (its upstream changed); how many rows.
pub(crate) fn forget_all(app: &App, repo: &str) -> Result<usize> {
    let _k = KEEPING.lock().unwrap_or_else(|e| e.into_inner());
    let paths: Vec<String> = app
        .engine
        .cache_list(repo, "", i64::MAX as usize)?
        .into_iter()
        .map(|row| row.path)
        .collect();
    Ok(app.engine.cache_evict(repo, &paths)?)
}

/// Fetched, or what was there before.
enum Got {
    Row(Box<CacheRow>),
    /// The upstream has nothing there.
    Missing,
    /// A file server's directory is elsewhere (its address, followed):
    /// not kept, as the client should go there.
    Moved(String),
}

/// Whether the upstream answered for what it has (it or a gateway in
/// front failing is no answer): a late one that did ends the quiet.
fn answered(sent: &reqwest::Result<reqwest::Response>) -> bool {
    sent.as_ref().is_ok_and(|resp| {
        let st = resp.status();
        st.is_success() || matches!(st.as_u16(), 304 | 404 | 410)
    })
}

/// What is asked for again when old: metadata, and a file server's
/// files.
fn renews(r: &RepoInfo, row: &CacheRow) -> bool {
    row.kind == CacheKind::Meta || (r.format == "files" && row.kind == CacheKind::File)
}

/// The cache row for `a`, fetched from the upstream when it is not
/// there (or, for metadata, too old).
async fn get(app: &Arc<App>, r: &RepoInfo, up: &Upstream, a: &Asked) -> Result<Got> {
    let (app2, name, path) = (app.clone(), r.name.clone(), a.path.clone());
    let have = tokio::task::spawn_blocking(move || app2.engine.cache_get(&name, &path))
        .await
        .map_err(|e| Error::Invalid(e.to_string()))??;
    let now = pkgpod_base::now();
    if let Some(row) = &have {
        let fresh = now - row.fetched < up.ttl;
        match row.kind {
            CacheKind::File if fresh || !renews(r, row) => {
                return Ok(Got::Row(Box::new(row.clone())));
            }
            CacheKind::Meta if fresh => return Ok(Got::Row(Box::new(row.clone()))),
            CacheKind::Miss if fresh => return Ok(Got::Missing),
            _ => {}
        }
    }
    let stale = have.clone().filter(|row| renews(r, row));
    if let Some(row) = &stale
        && is_quiet(&r.name, &a.path)
    {
        return Ok(Got::Row(Box::new(row.clone())));
    }
    let url = a
        .url
        .clone()
        .unwrap_or_else(|| format!("{}{}", up.base, a.path));
    let mut req = client().get(&url);
    if let Some(a) = accept(&r.format, a) {
        req = req.header(header::ACCEPT, a);
    }
    if let Some(row) = &stale {
        if !row.etag.is_empty() {
            req = req.header(header::IF_NONE_MATCH, &row.etag);
        }
        if !row.last_modified.is_empty() {
            req = req.header(header::IF_MODIFIED_SINCE, &row.last_modified);
        }
    }
    let sent = match &stale {
        // A copy to serve: not waited for long (what comes later is
        // still kept).
        Some(row) => {
            let (app2, r2, up2, a2) = (app.clone(), r.clone(), up.clone(), a.clone());
            let (have2, url2) = (have.clone(), url.clone());
            let then = move |sent: reqwest::Result<reqwest::Response>| async move {
                let answered = answered(&sent);
                let _ = got(&app2, &r2, &up2, &a2, have2, &url2, sent, now).await;
                answered
            };
            match waited(&r.name, &a.path, req.send(), then).await {
                Some(sent) => sent,
                None => return Ok(Got::Row(Box::new(row.clone()))),
            }
        }
        None => req.send().await,
    };
    got(app, r, up, a, have, &url, sent, now).await
}

/// What the upstream sent for `a` at `url` (`have`: what was kept),
/// asked for at `began`, kept: [`get`]'s answer.
#[allow(clippy::too_many_arguments)]
async fn got(
    app: &Arc<App>,
    r: &RepoInfo,
    up: &Upstream,
    a: &Asked,
    have: Option<CacheRow>,
    url: &str,
    sent: reqwest::Result<reqwest::Response>,
    began: i64,
) -> Result<Got> {
    let now = pkgpod_base::now();
    let resp = match sent {
        Ok(r) => r,
        Err(e) => {
            // Not there: the metadata as it was.
            return match have {
                Some(row) if renews(r, &row) => Ok(Got::Row(Box::new(row))),
                _ => Err(Error::Invalid(format!("the upstream: {e}"))),
            };
        }
    };
    let st = resp.status();
    if r.format == "files" && a.kind == CacheKind::Meta && resp.url().as_str() != url {
        return Ok(Got::Moved(resp.url().to_string()));
    }
    // A row of the second the fetch began in was kept since too, unless
    // the one it was sent for is of that second.
    let since = match &have {
        Some(row) if row.fetched >= began => began,
        _ => began - 1,
    };
    let put = |row: CacheRow| {
        let (app2, r2) = (app.clone(), r.clone());
        tokio::task::spawn_blocking(move || keep(&app2, &r2, &row, Some(since)))
    };
    if st == reqwest::StatusCode::NOT_MODIFIED
        && let Some(row) = have.clone().filter(|row| renews(r, row))
    {
        let (app2, r2, path) = (app.clone(), r.clone(), a.path.clone());
        let _ = tokio::task::spawn_blocking(move || renew(&app2, &r2, &path, Some(since))).await;
        return Ok(Got::Row(Box::new(row)));
    }
    if st == reqwest::StatusCode::NOT_FOUND || st == reqwest::StatusCode::GONE {
        let _ = put(CacheRow {
            path: a.path.clone(),
            kind: CacheKind::Miss,
            sha256: None,
            size: 0,
            content_type: String::new(),
            etag: String::new(),
            last_modified: String::new(),
            fetched: now,
            used: now,
            pinned: false,
            name: a.name.clone(),
            version: String::new(),
        })
        .await;
        return Ok(Got::Missing);
    }
    if !st.is_success() {
        return match have {
            Some(row) if renews(r, &row) => Ok(Got::Row(Box::new(row))),
            _ => Err(Error::Invalid(format!(
                "the upstream answered {st} for {url}"
            ))),
        };
    }
    let h = |k: header::HeaderName| {
        resp.headers()
            .get(k)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    };
    let (etag, lm, ct) = (
        h(header::ETAG),
        h(header::LAST_MODIFIED),
        h(header::CONTENT_TYPE),
    );
    if resp.content_length().is_some_and(|n| n > MAX_FILE) {
        return Err(Error::Invalid(format!(
            "{url} is larger than {MAX_FILE} bytes"
        )));
    }
    let (sha, size) =
        crate::serving::stream_to_store(r.store(), resp.bytes_stream(), MAX_FILE).await?;
    if let Some(want) = a.expect.clone() {
        let p = r.store().path(&sha);
        let ok = tokio::task::spawn_blocking(move || hash_file(&p, &want))
            .await
            .map_err(|e| Error::Invalid(e.to_string()))?
            .map_err(|e| Error::Invalid(e.to_string()))?;
        if !ok {
            // Not kept: the stored blob goes at the next collection.
            return Err(Error::Invalid(format!(
                "{url}: its digest is not the one the upstream's metadata gives (SHA-1 or integrity)"
            )));
        }
    }
    let row = CacheRow {
        path: a.path.clone(),
        kind: a.kind,
        sha256: Some(sha),
        size,
        content_type: ct,
        etag,
        last_modified: lm,
        fetched: now,
        used: now,
        pinned: have.as_ref().is_some_and(|r| r.pinned),
        name: a.name.clone(),
        version: a.version.clone(),
    };
    put(row.clone())
        .await
        .map_err(|e| Error::Invalid(e.to_string()))??;
    if a.kind == CacheKind::File && up.max > 0 {
        let (app2, name, max) = (app.clone(), r.name.clone(), up.max);
        let _ = tokio::task::spawn_blocking(move || app2.engine.cache_shrink(&name, max)).await;
    }
    Ok(Got::Row(Box::new(row)))
}

/// Whether a proxy has a package, as a group asks.
pub enum Has {
    Yes,
    No,
    /// The upstream could not say (not there, or an error): the group
    /// answers 502 (and logs this) rather than ask a later member, whose
    /// package of the same name is not the one meant.
    Failed(String),
}

/// Whether the upstream has package `name` (for groups): its metadata,
/// as cached; never asked for an excluded name.
pub async fn has_name(app: &Arc<App>, m: &Served, name: &str) -> Has {
    let up = match Upstream::of(&m.repo) {
        Ok(u) => u,
        Err(e) => return Has::Failed(e.to_string()),
    };
    let Some(path) = name_doc(&m.repo.format, name) else {
        return Has::No;
    };
    // Groups name a Maven artifact by its directory; the proxy (and its
    // exclude list) by groupId:artifactId.
    let name = match m.repo.format.as_str() {
        "maven" => match name.rsplit_once('/') {
            Some((group, artifact)) => format!("{}:{artifact}", group.replace('/', ".")),
            None => return Has::No,
        },
        _ => name.to_string(),
    };
    if up.excluded(&name) {
        return Has::No;
    }
    let mut a = Asked {
        path,
        kind: CacheKind::Meta,
        name,
        version: String::new(),
        count: false,
        url: None,
        expect: None,
    };
    // Where the upstream has it, as for a request to the proxy itself
    // (pypi and cargo metadata is not at the path under the base).
    match prepare(app, &m.repo, &up, &mut a).await {
        Ok(true) => {}
        Ok(false) => return Has::No,
        Err(e) => return Has::Failed(e.to_string()),
    }
    match get(app, &m.repo, &up, &a).await {
        Ok(Got::Row(_)) => Has::Yes,
        Ok(Got::Missing | Got::Moved(_)) => Has::No,
        Err(e) => Has::Failed(e.to_string()),
    }
}

pub(crate) async fn serve(app: Arc<App>, at: At, req: Request) -> Response {
    let r = at.served.repo.clone();
    // Its own refusals in its format's words (npm's JSON at an npm
    // proxy): to who may not read it, a write, what it has not.
    let refusal = |res| crate::serving::refusal(&r.format, res);
    let lost = || refusal(status(StatusCode::NOT_FOUND));
    if at.role.is_none() {
        if !matches!(*req.method(), Method::GET | Method::HEAD) {
            crate::serving::drain(req).await;
        }
        return refusal(crate::serving::deny(&at.caller)).await;
    }
    let method = req.method().clone();
    if method != Method::GET && method != Method::HEAD {
        // Its body read first, whatever the answer: else the connection
        // is closed under a client still sending it.
        crate::serving::drain(req).await;
        // A write the format answers in its own words.
        if let Some(res) = rules(&r.format).and_then(|x| x.own_write(&at.rel)) {
            return res.map(Body::new);
        }
        // A write to npm's own endpoints is the hosted registry's 404:
        // audit's as a hosted registry's is, dist-tag add and rm because
        // a proxy takes none.
        if r.format == "npm" && at.rel.first().map(String::as_str) == Some("-") {
            return crate::protocols::npm::not_found();
        }
        // The proxy's own words, the same to every caller, as a group's:
        // its upstream's address is not told to all who may read it.
        let mut res = text(
            StatusCode::METHOD_NOT_ALLOWED,
            format!("{} is a proxy: it is read only", r.name),
        );
        res.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return refusal(res).await;
    }
    if r.format == "files" {
        return files_serve(app, at, req).await;
    }
    if at.rel.is_empty() {
        return crate::serving::client_note(
            StatusCode::OK,
            format!(
                "{}: a proxy of {}.\n\nIts cache is listed in pkgpod's console.\n",
                r.name,
                r.setting_str("upstream")
            ),
        );
    }
    if r.format == "cargo" && at.rel == ["index", "config.json"] {
        // Its own, as a group's: crates through here, and the api here
        // (cargo logs in there; a publish there is refused above).
        let base = crate::serving::client_base(at.route.as_ref(), &at.host, &at.base, &req);
        return crate::serving::group::cargo_config(
            &base,
            !r.setting_bool("public"),
            req.headers(),
            method == Method::HEAD,
        );
    }
    // A pypi project's page asked for by a name not normalized: there,
    // as at a hosted repository (PEP 503), before its upstream is asked
    // (it is asked for the normalized name alone).
    if r.format == "pypi"
        && let Some(to) = pkgpod_pypi::protocol::redirect(&at.rel, &at.raw_path)
    {
        return to.map(Body::new);
    }
    // npm's dist-tags of a package are its packument's, read as that is
    // (kept, renewed, never asked for an excluded name).
    let own = rules(&r.format);
    let tags = match own {
        // A request read from another path's document (npm's
        // dist-tags, as above).
        Some(own) => own.view(&at.rel),
        None => (r.format == "npm")
            .then(|| npm_dist_tags(&at.rel))
            .flatten(),
    };
    let Some(mut a) = classify(&r.format, tags.unwrap_or(&at.rel)) else {
        return lost().await;
    };
    let up = match Upstream::of(&r) {
        Ok(u) => u,
        Err(e) => return text(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    if up.excluded(&a.name) {
        return lost().await;
    }
    match prepare(&app, &r, &up, &mut a).await {
        Ok(true) => {}
        Ok(false) => return lost().await,
        Err(e) => return text(StatusCode::BAD_GATEWAY, e.to_string()),
    }
    let row = match get(&app, &r, &up, &a).await {
        Ok(Got::Row(row)) => row,
        Ok(Got::Missing | Got::Moved(_)) => return lost().await,
        Err(e) => return text(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    let Some(sha) = row.sha256 else {
        return lost().await;
    };
    if let Some(own) = own
        && own.makes(&a)
    {
        let base = crate::serving::client_base(at.route.as_ref(), &at.host, &at.base, &req);
        let bytes = tokio::fs::read(r.store().path(&sha))
            .await
            .unwrap_or_default();
        let doc = Doc {
            bytes: &bytes,
            view: tags.is_some(),
            base: &base,
            headers: req.headers(),
            head: method == Method::HEAD,
        };
        let made = match own.make(&a, doc) {
            Made::Unreadable(words) => return text(StatusCode::BAD_GATEWAY, words.into()),
            made => made,
        };
        // Read, as a file served from here is.
        used(&app, &r.name, &a.path);
        return match made {
            Made::Reply(res) => res.map(Body::new),
            _ => lost().await,
        };
    }
    if r.format == "npm" && a.kind == CacheKind::Meta {
        // Its tarballs through here.
        let base = crate::serving::client_base(at.route.as_ref(), &at.host, &at.base, &req);
        let Some(mut v) = read_json(&r, &row).await else {
            return text(
                StatusCode::BAD_GATEWAY,
                "the upstream's document is not JSON".into(),
            );
        };
        // Read, as a file served from here is.
        used(&app, &r.name, &a.path);
        if tags.is_some() {
            return match v.get("dist-tags").filter(|t| t.is_object()) {
                Some(t) => npm_tags_reply(t),
                None => lost().await,
            };
        }
        if let Some(vs) = v["versions"].as_object_mut() {
            for m in vs.values_mut() {
                let file = m["dist"]["tarball"]
                    .as_str()
                    .and_then(|t| t.rsplit('/').next())
                    .map(String::from);
                if let Some(f) = file {
                    m["dist"]["tarball"] = json!(format!("{base}{}/-/{f}", npm_path(&a.name)));
                }
            }
        }
        // As the hosted registry answers its own: revalidated by an
        // ETag of the body sent.
        let head = method == Method::HEAD;
        return pkgpod_proto::reply::document(
            req.headers(),
            head,
            "application/json",
            v.to_string(),
        )
        .map(Body::new);
    }
    if r.format == "pypi" && a.kind == CacheKind::Meta {
        let base = crate::serving::client_base(at.route.as_ref(), &at.host, &at.base, &req);
        let Some(v) = read_json(&r, &row).await else {
            return text(
                StatusCode::BAD_GATEWAY,
                "the upstream's project page is not PEP 691 JSON".into(),
            );
        };
        used(&app, &r.name, &a.path);
        // JSON or HTML as Accept weighs them, the HTML named as asked:
        // as at a hosted repository.
        let accept = crate::serving::accept_of(req.headers());
        let form = pkgpod_pypi::protocol::Form::of(accept.as_deref().unwrap_or(""));
        return pypi_page(
            req.headers(),
            &v,
            &base,
            &a.name,
            form,
            method == Method::HEAD,
        );
    }
    let counts = crate::serving::stats::counts(req.method(), req.headers());
    let file = r.store().path(&sha);
    let name = at.rel.last().cloned().unwrap_or_default();
    let mut resp = crate::serving::serve_blob(&file, &sha, &name, None, false, req).await;
    kept_type(&mut resp, &row);
    if a.kind == CacheKind::Meta {
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    }
    if a.count {
        app.stats.named(counts, &resp, &r.name, &a.name, &a.version);
    }
    used(&app, &r.name, &a.path);
    resp
}

/// The type cache row `row` keeps for its file, on `resp`, an answer
/// of that file from the store: not on a 304, which has no body and so
/// none of a body's headers (RFC 9110 15.4.5), as the store's own 304
/// has none. A group relays it as it is.
fn kept_type(resp: &mut Response, row: &CacheRow) {
    if resp.status() == StatusCode::NOT_MODIFIED || row.content_type.is_empty() {
        return;
    }
    if let Ok(v) = HeaderValue::from_str(&row.content_type) {
        resp.headers_mut().insert(header::CONTENT_TYPE, v);
    }
}

/// Notes that `repo`'s cache row at `path` was served now, without
/// holding up the answer (the marks are written together later): the
/// cache's last use, which the console shows and evictions go by.
fn used(app: &Arc<App>, repo: &str, path: &str) {
    let (app2, name, path) = (app.clone(), repo.to_string(), path.to_string());
    tokio::spawn(async move {
        let _ = tokio::task::spawn_blocking(move || app2.engine.cache_used(&name, &path)).await;
    });
}

/// A prefetch's state for a path the server refuses as a request's.
const REFUSED_PATH: &str = "not a path: '.', '..', a NUL, a backslash or bytes not UTF-8 in it";

/// Fetches what `paths` name now (as a client asking would), so they are
/// there when the upstream is not; returns what each came to.
pub async fn prefetch(app: &Arc<App>, r: &RepoInfo, paths: &[String]) -> Result<Vec<Value>> {
    let up = Upstream::of(r)?;
    let mut out = Vec::new();
    for p in paths {
        // As a request's path is read: an encoded slash separates, and
        // what the server refuses to read is not asked for here either.
        let Some(rel) = crate::serving::segments(p) else {
            out.push(json!({"path": p, "state": REFUSED_PATH}));
            continue;
        };
        let Some(mut a) = classify(&r.format, &rel) else {
            out.push(json!({"path": p, "state": "not a file or document of this format"}));
            continue;
        };
        if up.excluded(&a.name) {
            out.push(json!({"path": p, "state": "excluded"}));
            continue;
        }
        match prepare(app, r, &up, &mut a).await {
            Ok(true) => {}
            Ok(false) => {
                out.push(json!({"path": p, "state": "not upstream"}));
                continue;
            }
            Err(e) => {
                out.push(json!({"path": p, "state": format!("failed: {e}")}));
                continue;
            }
        }
        let state = match get(app, r, &up, &a).await {
            Ok(Got::Row(row)) => format!("cached ({} bytes)", row.size),
            Ok(Got::Missing) => "not upstream".to_string(),
            Ok(Got::Moved(to)) => format!("moved upstream to {to}"),
            Err(e) => format!("failed: {e}"),
        };
        out.push(json!({"path": a.path, "state": state}));
    }
    Ok(out)
}

/// A project's page from its PEP 691 JSON, its files through here (the
/// project's name encoded in their links, as a path is), in the `form`
/// asked for, as a hosted repository's page is answered to a request
/// with headers `h`: asked for again each time, with an ETag of the
/// bytes sent (an If-None-Match that names it is answered 304), a HEAD
/// having the GET's headers; HTML or JSON at one URL, so it says it
/// varies by Accept, its 304 too.
fn pypi_page(
    h: &axum::http::HeaderMap,
    v: &Value,
    base: &str,
    project: &str,
    form: pkgpod_pypi::protocol::Form,
    head: bool,
) -> Response {
    let html = crate::serving::html;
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
    let mut r = pkgpod_proto::reply::document(h, head, form.content_type(), body).map(Body::new);
    r.headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Accept"));
    r
}

/// A package's dist-tags, as the hosted registry answers them: JSON,
/// asked for again each time, a HEAD saying its length.
fn npm_tags_reply(t: &Value) -> Response {
    let mut r = Response::new(Body::from(t.to_string()));
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    r
}

fn text(st: StatusCode, m: String) -> Response {
    let mut r = Response::new(Body::from(format!("{m}\n")));
    *r.status_mut() = st;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

/// A cache row as the API shows it.
pub fn row_json(r: &CacheRow) -> Value {
    json!({
        "path": r.path, "kind": r.kind, "size": r.size,
        "sha256": r.sha256.as_ref().map(Digest::hex),
        "fetched": r.fetched, "used": r.used, "pinned": r.pinned,
        "name": r.name, "version": r.version,
    })
}

// ---- files: a proxy of any file server ----

/// A files proxy: a directory is the upstream's listing, as pkgpod lists
/// it; a file is served from the cache when it is there and fresh (or
/// the upstream says it has not changed), and otherwise streamed to the
/// client as it arrives while it is kept, so a large image does not
/// keep the client waiting until it is all here.
async fn files_serve(app: Arc<App>, at: At, req: Request) -> Response {
    let r = at.served.repo.clone();
    let up = match Upstream::of(&r) {
        Ok(u) => u,
        Err(e) => return text(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    let head = req.method() == Method::HEAD;
    if at.rel.is_empty() || at.raw_path.ends_with('/') {
        let query = req.uri().query().unwrap_or("");
        return files_listing(&app, &r, &up, &at, query, head).await;
    }
    let Some(a) = files(&at.rel) else {
        return status(StatusCode::NOT_FOUND);
    };
    if up.excluded(&a.name) {
        return status(StatusCode::NOT_FOUND);
    }
    // Being fetched for another client: this one reads the same file.
    let key = (r.name.clone(), a.path.clone());
    if req.method() != Method::HEAD
        && let Some(f) = flights::current(&key)
    {
        return follow(&app, &r, &up, &a, f, req).await;
    }
    let have = {
        let (app2, name, path) = (app.clone(), r.name.clone(), a.path.clone());
        tokio::task::spawn_blocking(move || app2.engine.cache_get(&name, &path))
            .await
            .ok()
            .and_then(|r| r.ok())
            .flatten()
            .filter(|row| row.kind == CacheKind::File)
    };
    let fresh = have
        .as_ref()
        .is_some_and(|row| pkgpod_base::now() - row.fetched < up.ttl);
    // Kept and fresh, a part of a file not here yet (fetched whole
    // first), or a HEAD of what is kept: as any proxy serves.
    let ranged = req.headers().contains_key(header::RANGE);
    if fresh || (ranged && have.is_none()) || (head && have.is_some()) {
        return files_cached(&app, &r, &up, &a, req).await;
    }
    let url = format!("{}{}", up.base, a.path);
    if head {
        // Not kept: what the upstream says of it, nothing fetched.
        return match client().head(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                // The headers its GET, streamed through, then has. Its
                // length as the upstream's Content-Length says it (the
                // answer to a HEAD has no body to measure), or none, as
                // that GET then says none: a body of no known size,
                // never sent to a HEAD, where an empty one would say 0.
                let h = |k: header::HeaderName| {
                    resp.headers()
                        .get(k)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string()
                };
                let length = h(header::CONTENT_LENGTH).parse::<u64>().ok();
                let none = futures_util::stream::empty::<std::io::Result<axum::body::Bytes>>();
                let mut out = Response::new(Body::from_stream(none));
                let (ct, lm) = (h(header::CONTENT_TYPE), h(header::LAST_MODIFIED));
                streamed_headers(out.headers_mut(), length, &ct, &lm);
                out
            }
            Ok(resp) if matches!(resp.status().as_u16(), 404 | 410) => {
                status(StatusCode::NOT_FOUND)
            }
            Ok(resp) => text(
                StatusCode::BAD_GATEWAY,
                format!("the upstream answered {} for {url}", resp.status()),
            ),
            Err(e) => text(StatusCode::BAD_GATEWAY, format!("the upstream: {e}")),
        };
    }
    // While the upstream did not answer in time: what is kept, without
    // asking it.
    if have.is_some() && is_quiet(&r.name, &a.path) {
        return files_kept(&app, &r, &a, have, req).await;
    }
    // The first to fetch it leads; one that came a moment later follows.
    let lead = match flights::claim(&key) {
        flights::Claim::Follow(f) => return follow(&app, &r, &up, &a, f, req).await,
        flights::Claim::Lead(l) => Some(l),
    };
    let began = pkgpod_base::now();
    let mut q = client().get(&url);
    if let Some(row) = &have {
        if !row.etag.is_empty() {
            q = q.header(header::IF_NONE_MATCH, &row.etag);
        }
        if !row.last_modified.is_empty() {
            q = q.header(header::IF_MODIFIED_SINCE, &row.last_modified);
        }
    }
    let sent = match &have {
        // A copy to serve: not waited for long (what comes later is
        // still kept). With no client to stream it to, as metadata is:
        // not modified, fresh again; gone; changed, read whole into the
        // store, and not read on once it cannot be kept (larger than a
        // file is kept, or the store refusing it).
        Some(_) => {
            let (app2, r2, up2, a2) = (app.clone(), r.clone(), up.clone(), a.clone());
            let (have2, url2) = (have.clone(), url.clone());
            let then = move |sent: reqwest::Result<reqwest::Response>| async move {
                let answered = answered(&sent);
                let _ = got(&app2, &r2, &up2, &a2, have2, &url2, sent, began).await;
                answered
            };
            match waited(&r.name, &a.path, q.send(), then).await {
                Some(sent) => sent,
                None => return files_kept(&app, &r, &a, have, req).await,
            }
        }
        None => q.send().await,
    };
    let resp = match sent {
        Ok(resp) => resp,
        // Not there: what is kept, as it was.
        Err(_) if have.is_some() => return files_kept(&app, &r, &a, have, req).await,
        Err(e) => return text(StatusCode::BAD_GATEWAY, format!("the upstream: {e}")),
    };
    let st = resp.status();
    if st == reqwest::StatusCode::NOT_MODIFIED && have.is_some() {
        let (app2, name, path) = (app.clone(), r.name.clone(), a.path.clone());
        let _ = tokio::task::spawn_blocking(move || app2.engine.cache_fresh(&name, &path)).await;
        return files_kept(&app, &r, &a, have, req).await;
    }
    if st == reqwest::StatusCode::NOT_FOUND || st == reqwest::StatusCode::GONE {
        // Gone upstream: so here, from now on.
        files_gone(&app, &r, &a).await;
        return status(StatusCode::NOT_FOUND);
    }
    if !st.is_success() {
        if have.is_some() {
            return files_kept(&app, &r, &a, have, req).await;
        }
        return text(
            StatusCode::BAD_GATEWAY,
            format!("the upstream answered {st} for {url}"),
        );
    }
    if ranged {
        // Changed upstream, and a part asked for: fetched whole first.
        return files_cached(&app, &r, &up, &a, req).await;
    }
    let counts = crate::serving::stats::counts(req.method(), req.headers());
    let resp = files_stream(
        &app,
        &r,
        &up,
        &a,
        have.is_some_and(|h| h.pinned),
        resp,
        lead,
    )
    .await;
    app.stats.named(counts, &resp, &r.name, &a.name, "");
    resp
}

/// Keeps that the upstream has nothing at `a` (404, 410).
async fn files_gone(app: &Arc<App>, r: &RepoInfo, a: &Asked) {
    let now = pkgpod_base::now();
    let row = CacheRow {
        path: a.path.clone(),
        kind: CacheKind::Miss,
        sha256: None,
        size: 0,
        content_type: String::new(),
        etag: String::new(),
        last_modified: String::new(),
        fetched: now,
        used: now,
        pinned: false,
        name: a.name.clone(),
        version: String::new(),
    };
    let (app2, r2) = (app.clone(), r.clone());
    let _ = tokio::task::spawn_blocking(move || keep(&app2, &r2, &row, None)).await;
}

/// Serves a file another request is fetching: from the file as it
/// grows, or (once it is kept, or when that fetch failed) as any.
async fn follow(
    app: &Arc<App>,
    r: &RepoInfo,
    up: &Upstream,
    a: &Asked,
    f: Arc<flights::Flight>,
    req: Request,
) -> Response {
    let mut rx = f.watch();
    // Until the other request has its answer from the upstream.
    loop {
        if !matches!(*rx.borrow(), flights::State::Starting) {
            break;
        }
        if rx.changed().await.is_err() {
            break;
        }
    }
    let now = rx.borrow().clone();
    let ranged = req.headers().contains_key(header::RANGE);
    let flights::State::Streaming {
        path,
        length,
        content_type,
        last_modified,
        ..
    } = now
    else {
        return files_cached(app, r, up, a, req).await;
    };
    if ranged {
        // A part: once it is all here.
        while matches!(*rx.borrow(), flights::State::Streaming { .. }) {
            if rx.changed().await.is_err() {
                break;
            }
        }
        return files_cached(app, r, up, a, req).await;
    }
    let Ok(file) = tokio::fs::File::open(&path).await else {
        // Moved into the store: kept once the lead has put it in the
        // cache (before, the cache does not have it and this one would
        // fetch it again).
        while matches!(*rx.borrow(), flights::State::Streaming { .. }) {
            if rx.changed().await.is_err() {
                break;
            }
        }
        return files_cached(app, r, up, a, req).await;
    };
    let counts = crate::serving::stats::counts(req.method(), req.headers());
    let body =
        futures_util::stream::unfold((file, rx, 0u64), |(mut file, mut rx, sent)| async move {
            use tokio::io::AsyncReadExt;
            loop {
                let (written, end) = match &*rx.borrow() {
                    flights::State::Streaming { written, .. } => (*written, false),
                    flights::State::Done { written } => (*written, true),
                    _ => (0, true),
                };
                if sent < written {
                    let want = (written - sent).min(256 << 10) as usize;
                    let mut buf = vec![0u8; want];
                    return match file.read(&mut buf).await {
                        Ok(0) | Err(_) => Some((
                            Err(std::io::Error::other("the file being fetched went away")),
                            (file, rx, u64::MAX),
                        )),
                        Ok(n) => {
                            buf.truncate(n);
                            Some((
                                Ok(axum::body::Bytes::from(buf)),
                                (file, rx, sent + n as u64),
                            ))
                        }
                    };
                }
                if end {
                    if sent == written && written > 0
                        || matches!(*rx.borrow(), flights::State::Done { .. })
                    {
                        return None;
                    }
                    return if sent == u64::MAX {
                        None
                    } else {
                        Some((
                            Err(std::io::Error::other("the upstream broke off")),
                            (file, rx, u64::MAX),
                        ))
                    };
                }
                if rx.changed().await.is_err() {
                    return None;
                }
            }
        });
    let mut out = Response::new(Body::from_stream(body));
    // The lead's headers, as it streams the same file.
    streamed_headers(out.headers_mut(), length, &content_type, &last_modified);
    app.stats.named(counts, &out, &r.name, &a.name, "");
    out
}

/// Files a proxy is fetching now, by (repository, path): requests for
/// one meanwhile follow the first instead of asking the upstream again.
mod flights {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, OnceLock};

    #[derive(Debug, Clone)]
    pub enum State {
        /// Asking the upstream.
        Starting,
        /// Being written to `path`; `written` bytes so far.
        Streaming {
            path: PathBuf,
            length: Option<u64>,
            content_type: String,
            last_modified: String,
            written: u64,
        },
        /// All written, and kept.
        Done { written: u64 },
        /// Not streamed (the upstream said it had not changed, or had it
        /// not, or failed): ask as any request does.
        Over,
    }

    pub struct Flight {
        tx: tokio::sync::watch::Sender<State>,
    }

    impl Flight {
        pub fn watch(&self) -> tokio::sync::watch::Receiver<State> {
            self.tx.subscribe()
        }
    }

    type Key = (String, String);

    fn all() -> &'static Mutex<HashMap<Key, Arc<Flight>>> {
        static M: OnceLock<Mutex<HashMap<Key, Arc<Flight>>>> = OnceLock::new();
        M.get_or_init(Default::default)
    }

    pub enum Claim {
        Lead(Lead),
        Follow(Arc<Flight>),
    }

    /// The flight fetching this file now, if any.
    pub fn current(key: &Key) -> Option<Arc<Flight>> {
        all()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .cloned()
    }

    /// The first asking for a file leads its fetch; the others follow.
    pub fn claim(key: &Key) -> Claim {
        let mut m = all().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = m.get(key) {
            return Claim::Follow(f.clone());
        }
        let (tx, _) = tokio::sync::watch::channel(State::Starting);
        let f = Arc::new(Flight { tx });
        m.insert(key.clone(), f.clone());
        Claim::Lead(Lead {
            key: key.clone(),
            flight: f,
            over: false,
        })
    }

    /// The leading request's hold on a flight: ended (Over, unless Done)
    /// and forgotten when dropped, however the request ends.
    pub struct Lead {
        key: Key,
        flight: Arc<Flight>,
        over: bool,
    }

    impl Lead {
        pub fn streaming(
            &self,
            path: PathBuf,
            length: Option<u64>,
            content_type: &str,
            last_modified: &str,
        ) {
            self.flight.tx.send_replace(State::Streaming {
                path,
                length,
                content_type: content_type.to_string(),
                last_modified: last_modified.to_string(),
                written: 0,
            });
        }

        pub fn wrote(&self, n: u64) {
            self.flight.tx.send_modify(|s| {
                if let State::Streaming { written, .. } = s {
                    *written = n;
                }
            });
        }

        pub fn done(&mut self, n: u64) {
            self.over = true;
            self.flight.tx.send_replace(State::Done { written: n });
        }
    }

    impl Drop for Lead {
        fn drop(&mut self) {
            if !self.over {
                self.flight.tx.send_replace(State::Over);
            }
            let mut m = all().lock().unwrap_or_else(|e| e.into_inner());
            if m.get(&self.key)
                .is_some_and(|f| Arc::ptr_eq(f, &self.flight))
            {
                m.remove(&self.key);
            }
        }
    }
}

/// Through the common proxy path: the cache row, fetched whole when
/// needed, then served as a blob is (ranges, validators).
async fn files_cached(
    app: &Arc<App>,
    r: &RepoInfo,
    up: &Upstream,
    a: &Asked,
    req: Request,
) -> Response {
    let row = match get(app, r, up, a).await {
        Ok(Got::Row(row)) => Some(*row),
        Ok(Got::Missing | Got::Moved(_)) => return status(StatusCode::NOT_FOUND),
        Err(e) => return text(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    files_kept(app, r, a, row, req).await
}

/// Serves what the cache keeps for `a`.
async fn files_kept(
    app: &Arc<App>,
    r: &RepoInfo,
    a: &Asked,
    row: Option<CacheRow>,
    req: Request,
) -> Response {
    let Some(row) = row else {
        return status(StatusCode::NOT_FOUND);
    };
    let Some(sha) = row.sha256 else {
        return status(StatusCode::NOT_FOUND);
    };
    let counts = crate::serving::stats::counts(req.method(), req.headers());
    let file = r.store().path(&sha);
    let name = a.path.rsplit('/').next().unwrap_or("").to_string();
    let name = String::from_utf8_lossy(&crate::serving::percent_decode(&name)).into_owned();
    let mut resp = crate::serving::serve_blob(&file, &sha, &name, None, true, req).await;
    kept_type(&mut resp, &row);
    app.stats.named(counts, &resp, &r.name, &a.name, "");
    used(app, &r.name, &a.path);
    resp
}

/// The upstream's answer passed to the client as it arrives, and kept:
/// when the last byte is in, the file is put in the store and the cache
/// row written. A client that goes away, an upstream that breaks off or
/// a file over the limit leaves nothing kept.
async fn files_stream(
    app: &Arc<App>,
    r: &RepoInfo,
    up: &Upstream,
    a: &Asked,
    pinned: bool,
    resp: reqwest::Response,
    lead: Option<flights::Lead>,
) -> Response {
    use futures_util::StreamExt;
    use std::io::Write;
    let h = |k: header::HeaderName| {
        resp.headers()
            .get(k)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    };
    let (etag, lm, ct) = (
        h(header::ETAG),
        h(header::LAST_MODIFIED),
        h(header::CONTENT_TYPE),
    );
    let length = resp.content_length();
    let store = r.store();
    let inc = if length.is_some_and(|n| n > MAX_FILE) {
        None
    } else {
        let s = store.clone();
        tokio::task::spawn_blocking(move || s.incoming())
            .await
            .ok()
            .and_then(|r| r.ok())
    };
    // Others asking for it meanwhile read what is written.
    let lead = match (lead, &inc) {
        (Some(l), Some(i)) => {
            l.streaming(i.path().to_path_buf(), length, &ct, &lm);
            Some(l)
        }
        _ => None,
    };
    let now = pkgpod_base::now();
    let row = CacheRow {
        path: a.path.clone(),
        kind: CacheKind::File,
        sha256: None,
        size: 0,
        content_type: ct.clone(),
        etag,
        last_modified: lm.clone(),
        fetched: now,
        used: now,
        pinned,
        name: a.name.clone(),
        version: String::new(),
    };
    struct Tee {
        up: futures_util::stream::BoxStream<'static, reqwest::Result<axum::body::Bytes>>,
        inc: Option<pkgpod_base::store::Incoming>,
        n: u64,
        /// What the upstream said it sends.
        length: Option<u64>,
        keep: Option<(Arc<App>, RepoInfo, CacheRow, u64)>,
        store: pkgpod_base::store::Store,
        done: bool,
        lead: Option<flights::Lead>,
    }
    impl Tee {
        /// Every byte is in: the file into the store and the cache.
        async fn finish(&mut self) {
            let (Some(inc), Some((app, repo, mut row, max))) = (self.inc.take(), self.keep.take())
            else {
                return;
            };
            if self.length.is_some_and(|l| l != self.n) {
                return;
            }
            let store = self.store.clone();
            let kept = tokio::task::spawn_blocking(move || {
                let (sha, size) = store.commit(inc, None).ok()?;
                row.sha256 = Some(sha);
                row.size = size;
                // Its upstream changed meanwhile: not kept, so not done
                // either (those following ask again).
                if !keep(&app, &repo, &row, None).ok()? {
                    return None;
                }
                if max > 0 {
                    let _ = app.engine.cache_shrink(&repo.name, max);
                }
                Some(())
            })
            .await;
            if let (Ok(Some(())), Some(l)) = (kept, self.lead.as_mut()) {
                l.done(self.n);
            }
        }
    }
    let tee = Tee {
        up: resp.bytes_stream().boxed(),
        inc,
        n: 0,
        length,
        keep: Some((app.clone(), r.clone(), row, up.max)),
        store,
        done: false,
        lead,
    };
    let body = futures_util::stream::unfold(tee, |mut t| async move {
        if t.done {
            return None;
        }
        match t.up.next().await {
            Some(Ok(b)) => {
                t.n += b.len() as u64;
                if let Some(inc) = t.inc.as_mut()
                    && (t.n > MAX_FILE || inc.write_all(&b).is_err())
                {
                    t.inc = None;
                    // Not kept: those following stop here too.
                    t.lead = None;
                }
                if let Some(l) = &t.lead {
                    l.wrote(t.n);
                }
                // With a length the client stops reading at the last
                // byte, before this stream would end: kept now.
                if t.length == Some(t.n) {
                    t.finish().await;
                }
                Some((Ok::<_, std::io::Error>(b), t))
            }
            Some(Err(e)) => {
                t.done = true;
                t.inc = None;
                t.lead = None;
                Some((Err(std::io::Error::other(e)), t))
            }
            None => {
                t.done = true;
                t.finish().await;
                None
            }
        }
    });
    let mut out = Response::new(Body::from_stream(body));
    streamed_headers(out.headers_mut(), length, &ct, &lm);
    out
}

/// The headers of a file streamed from the upstream as it arrives (the
/// length, type and time the upstream says, `ct` and `lm` empty where
/// it says none), and so of a HEAD of a file not kept and of a GET that
/// follows another's fetch of it: its length if known, its type or
/// bytes, its time, asked for again each time (it is not yet what is
/// kept), sandboxed.
fn streamed_headers(hs: &mut axum::http::HeaderMap, length: Option<u64>, ct: &str, lm: &str) {
    if let Some(n) = length {
        hs.insert(header::CONTENT_LENGTH, HeaderValue::from(n));
    }
    if let Ok(v) = HeaderValue::from_str(if ct.is_empty() {
        "application/octet-stream"
    } else {
        ct
    }) {
        hs.insert(header::CONTENT_TYPE, v);
    }
    if let Ok(v) = HeaderValue::from_str(lm)
        && !lm.is_empty()
    {
        hs.insert(header::LAST_MODIFIED, v);
    }
    hs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    crate::serving::sandbox(hs);
}

/// A directory of the upstream, listed as pkgpod lists its own: the
/// upstream's HTML listing (kept as metadata) read for its entries; a
/// file kept here shows its size. A HEAD (`head`) has the GET's
/// headers, its length too, and no body.
async fn files_listing(
    app: &Arc<App>,
    r: &RepoInfo,
    up: &Upstream,
    at: &At,
    query: &str,
    head: bool,
) -> Response {
    let dir = if at.rel.is_empty() {
        String::new()
    } else {
        format!("{}/", joined(&at.rel))
    };
    match files_entries(app, r, up, &at.rel).await {
        Ok(entries) => crate::serving::listing(
            &at.raw_path,
            entries,
            query,
            head,
            &Default::default(),
            None,
        ),
        Err(Listed::Missing) => status(StatusCode::NOT_FOUND),
        Err(Listed::Moved(to)) => {
            // Within the upstream: the same place through here.
            let mount = at.raw_path.strip_suffix(dir.as_str()).unwrap_or("");
            match to.strip_prefix(up.base.as_str()) {
                Some(rest) if mount.ends_with('/') => {
                    axum::response::Redirect::temporary(&format!("{mount}{rest}")).into_response()
                }
                _ => text(
                    StatusCode::BAD_GATEWAY,
                    format!("the upstream moves {}{dir} out of itself, to {to}", up.base),
                ),
            }
        }
        Err(Listed::Failed(e)) => text(StatusCode::BAD_GATEWAY, e),
    }
}

/// Why a files proxy has no listing for a directory.
enum Listed {
    Missing,
    Moved(String),
    Failed(String),
}

/// The entries of an upstream directory (`rel`) of a files proxy.
async fn files_entries(
    app: &Arc<App>,
    r: &RepoInfo,
    up: &Upstream,
    rel: &[String],
) -> std::result::Result<Vec<crate::serving::ListEntry>, Listed> {
    let dir = if rel.is_empty() {
        String::new()
    } else {
        format!("{}/", joined(rel))
    };
    let url = format!("{}{dir}", up.base);
    let a = Asked {
        // The root's key: no path starts with a slash otherwise.
        path: if dir.is_empty() {
            "/".into()
        } else {
            dir.clone()
        },
        kind: CacheKind::Meta,
        name: dir.clone(),
        version: String::new(),
        count: false,
        url: Some(url.clone()),
        expect: None,
    };
    let row = match get(app, r, up, &a).await {
        Ok(Got::Row(row)) => *row,
        Ok(Got::Missing) => return Err(Listed::Missing),
        Ok(Got::Moved(to)) => return Err(Listed::Moved(to)),
        Err(e) => return Err(Listed::Failed(e.to_string())),
    };
    let Some(sha) = row.sha256 else {
        return Err(Listed::Missing);
    };
    let (store, app2, name, prefix) = (r.store(), app.clone(), r.name.clone(), dir.clone());
    let read = tokio::task::spawn_blocking(move || {
        let html = store.read(&sha).ok()?;
        let kept = app2
            .engine
            .cache_list(&name, &prefix, 100_000)
            .unwrap_or_default();
        Some((html, kept))
    })
    .await
    .ok()
    .flatten();
    let Some((html, kept)) = read else {
        return Err(Listed::Failed("the upstream's listing is not here".into()));
    };
    // Read, as the proxy's other documents are (a group's listing too).
    used(app, &r.name, &a.path);
    let Ok(base) = reqwest::Url::parse(&url) else {
        return Err(Listed::Missing);
    };
    let (found, _) = pkgpod_mirror::files::parse_listing(&base, &String::from_utf8_lossy(&html));
    let sizes: std::collections::HashMap<&str, u64> = kept
        .iter()
        .filter(|k| k.kind == CacheKind::File)
        .filter_map(|k| Some((k.path.strip_prefix(dir.as_str())?, k.size)))
        .filter(|(rest, _)| !rest.contains('/'))
        .collect();
    Ok(found
        .into_iter()
        .map(|(name, is_dir, _)| crate::serving::ListEntry {
            size: if is_dir {
                None
            } else {
                sizes.get(percent_encode(&name).as_str()).copied()
            },
            name,
            dir: is_dir,
            modified: None,
        })
        .collect())
}

/// A files proxy's entries for a group's listing: none when the
/// upstream has no such directory, an error when it could not be read
/// (it failed, or moved the directory: a group lists no redirect).
pub(crate) async fn group_entries(
    app: &Arc<App>,
    m: &Served,
    rel: &[String],
) -> std::result::Result<Option<Vec<crate::serving::ListEntry>>, String> {
    let up = Upstream::of(&m.repo).map_err(|e| e.to_string())?;
    match files_entries(app, &m.repo, &up, rel).await {
        Ok(es) => Ok(Some(es)),
        Err(Listed::Missing) => Ok(None),
        Err(Listed::Moved(to)) => Err(format!("the upstream moves the directory to {to}")),
        Err(Listed::Failed(e)) => Err(e),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn urls_and_pypi() {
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
        let a = classify("pypi", &v(&["simple", "Foo.Bar"])).unwrap();
        assert_eq!(
            (a.kind, a.name.as_str(), a.path.as_str()),
            (CacheKind::Meta, "foo-bar", "simple/foo-bar/")
        );
        let a = classify(
            "pypi",
            &v(&["files", "foo-bar", "foo_bar-1.2-py3-none-any.whl"]),
        )
        .unwrap();
        assert_eq!(
            (a.kind, a.version.as_str(), a.count),
            (CacheKind::File, "1.2", true)
        );
        let a = classify("pypi", &v(&["files", "foo-bar", "foo_bar-1.2.tar.gz"])).unwrap();
        assert_eq!(a.version, "1.2");
        let a = classify(
            "pypi",
            &v(&["files", "foo-bar", "foo_bar-1.2-py3-none-any.whl.metadata"]),
        )
        .unwrap();
        assert!(!a.count);
    }

    /// A proxy's pypi project page, HTML or JSON as asked, says that it
    /// varies by Accept, and a HEAD has the GET's length.
    #[tokio::test]
    async fn a_pypi_page_varies_by_accept() {
        let doc = json!({"meta": {"api-version": "1.0"}, "name": "hello",
                         "files": [{"filename": "hello-1.0.tar.gz", "url": "x",
                                    "hashes": {"sha256": "0".repeat(64)}}]});
        use pkgpod_pypi::protocol::Form;
        for form in [Form::Html, Form::PepHtml, Form::Json] {
            let mut got = Vec::new();
            for head in [false, true] {
                let none = axum::http::HeaderMap::new();
                let r = pypi_page(&none, &doc, "http://h/pp/", "hello", form, head);
                let vary: Vec<String> = r
                    .headers()
                    .get_all(header::VARY)
                    .iter()
                    .map(|v| v.to_str().unwrap().to_string())
                    .collect();
                let len = r
                    .headers()
                    .get(header::CONTENT_LENGTH)
                    .map(|v| v.to_str().unwrap().to_string());
                let b = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
                got.push((vary, len, b.len()));
            }
            let n = got[0].2;
            assert!(n > 0, "{form:?}");
            let want = (vec!["Accept".to_string()], Some(n.to_string()));
            assert_eq!(
                got,
                [(want.0.clone(), want.1.clone(), n), (want.0, want.1, 0)],
                "{form:?}"
            );
        }
    }

    /// A pypi proxy's project page is JSON or HTML by the q-values of
    /// Accept, as a hosted repository's: JSON refused (q=0) or weighed
    /// below HTML is HTML; `*/*` and no Accept are HTML.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pypi_proxy_page_weighs_accept() {
        use tower::ServiceExt;
        let (_d, app) = app();
        let up = stub(|_, path, c| match path {
            "/simple/hello/" => reply(
                c,
                "200 OK\r\nContent-Type: application/vnd.pypi.simple.v1+json",
                json!({"meta": {"api-version": "1.0"}, "name": "hello",
                       "files": [{"filename": "hello-1.0.0.tar.gz",
                                  "url": "hello-1.0.0.tar.gz", "hashes": {}}]})
                .to_string()
                .as_bytes(),
            ),
            _ => reply(c, "404 Not Found", b""),
        });
        proxy_repo(&app, "pp", "pypi", &format!("{up}simple/"));
        let (json, html) = (
            "application/vnd.pypi.simple.v1+json",
            "text/html; charset=utf-8",
        );
        // "": no Accept.
        let html_asked = [
            "",
            "text/html",
            "*/*",
            "application/vnd.pypi.simple.v1+json;q=0, text/html",
            "application/vnd.pypi.simple.v1+json; q=0",
            "application/vnd.pypi.simple.v1+json; q=0.5, text/html",
            "application/vnd.pypi.simple.v1+json; q=0.2, */*; q=0.5",
        ];
        let json_asked = [
            json,
            "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01",
            "text/html; q=0.5, application/vnd.pypi.simple.v1+json",
        ];
        let cases = html_asked.map(|a| (a, html));
        for (accept, want) in cases.into_iter().chain(json_asked.map(|a| (a, json))) {
            let mut req = axum::http::Request::builder()
                .uri("/pp/simple/hello/")
                .header(header::HOST, "localhost");
            if !accept.is_empty() {
                req = req.header(header::ACCEPT, accept);
            }
            let resp = crate::serving::router(app.clone())
                .oneshot(req.body(Body::empty()).unwrap())
                .await
                .unwrap();
            let st = resp.status();
            let ct = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|v| v.to_str().unwrap().to_string());
            let b = axum::body::to_bytes(resp.into_body(), 1 << 16)
                .await
                .unwrap();
            let body = String::from_utf8(b.to_vec()).unwrap();
            assert_eq!(
                (st, ct.as_deref(), body.starts_with('{')),
                (StatusCode::OK, Some(want), want == json),
                "Accept {accept:?}: {body}"
            );
        }
    }

    /// A pypi proxy's project page weighs every Accept line, as one
    /// list (RFC 9110, 5.3), not the first alone.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pypi_proxy_page_reads_every_accept_line() {
        use tower::ServiceExt;
        let (_d, app) = app();
        let up = stub(|_, path, c| match path {
            "/simple/hello/" => reply(
                c,
                "200 OK\r\nContent-Type: application/vnd.pypi.simple.v1+json",
                json!({"meta": {"api-version": "1.0"}, "name": "hello",
                       "files": [{"filename": "hello-1.0.0.tar.gz",
                                  "url": "hello-1.0.0.tar.gz", "hashes": {}}]})
                .to_string()
                .as_bytes(),
            ),
            _ => reply(c, "404 Not Found", b""),
        });
        proxy_repo(&app, "pp", "pypi", &format!("{up}simple/"));
        let json = "application/vnd.pypi.simple.v1+json";
        let cases = [
            (["text/html; q=0.5", json], json),
            (
                ["application/vnd.pypi.simple.v1+json; q=0.5", "text/html"],
                "text/html; charset=utf-8",
            ),
        ];
        let mut wrong = Vec::new();
        for (lines, want) in cases {
            let mut req = axum::http::Request::builder()
                .uri("/pp/simple/hello/")
                .header(header::HOST, "localhost");
            for l in lines {
                req = req.header(header::ACCEPT, l);
            }
            let req = req.body(Body::empty()).unwrap();
            assert_eq!(req.headers().get_all(header::ACCEPT).iter().count(), 2);
            let resp = crate::serving::router(app.clone())
                .oneshot(req)
                .await
                .unwrap();
            let got = (
                resp.status(),
                resp.headers()
                    .get(header::CONTENT_TYPE)
                    .map(|v| v.to_str().unwrap().to_string()),
            );
            if got != (StatusCode::OK, Some(want.to_string())) {
                wrong.push(format!("{lines:?}: {got:?}, {want} expected"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A pypi project name that normalizes to nothing (`-`, `_.`) names
    /// no project: neither its page nor a file of it is a request of
    /// the proxy's, nor is a group's lookup of it a document of the
    /// upstream (which would be its index's `simple//`).
    #[test]
    fn a_pypi_name_of_nothing_is_no_project() {
        let mut wrong = Vec::new();
        for rel in [
            &["simple", "-"][..],
            &["simple", "_."][..],
            &["files", "-", "x-1.0.tar.gz"][..],
        ] {
            if let Some(a) = classify("pypi", &v(rel)) {
                wrong.push(format!("{rel:?}: asked as {}", a.path));
            }
        }
        if let Some(p) = name_doc("pypi", "") {
            wrong.push(format!("a group's lookup of no name: asked as {p}"));
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A pypi proxy's project page is a hosted page's equal. A name not
    /// normalized is a 308 to the normalized one and a name that is
    /// nothing normalized a 404, neither asked of the upstream; the
    /// page has an ETag of the bytes sent, and an If-None-Match that
    /// names it is answered 304 with that ETag, Cache-Control and Vary
    /// and no body, by GET and HEAD.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pypi_proxy_page_revalidates_and_redirects() {
        use tower::ServiceExt;
        let (_d, app) = app();
        let asked = Arc::new(Mutex::new(Vec::<String>::new()));
        let asked2 = asked.clone();
        let up = stub(move |_, path, c| {
            asked2.lock().unwrap().push(path.to_string());
            match path {
                "/simple/hello/" => reply(
                    c,
                    "200 OK\r\nContent-Type: application/vnd.pypi.simple.v1+json",
                    json!({"meta": {"api-version": "1.0"}, "name": "hello",
                           "files": [{"filename": "hello-1.0.0.tar.gz",
                                      "url": "hello-1.0.0.tar.gz", "hashes": {}}]})
                    .to_string()
                    .as_bytes(),
                ),
                _ => reply(c, "404 Not Found", b""),
            }
        });
        proxy_repo(&app, "pp", "pypi", &format!("{up}simple/"));
        let ask = |method: Method, path: &str, inm: Option<&str>| {
            let mut req = axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, "localhost");
            if let Some(v) = inm {
                req = req.header(header::IF_NONE_MATCH, v);
            }
            let app = app.clone();
            async move {
                let resp = crate::serving::router(app)
                    .oneshot(req.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let st = resp.status();
                let said = |k: header::HeaderName| {
                    resp.headers()
                        .get(k)
                        .map(|v| v.to_str().unwrap().to_string())
                };
                let h = [
                    said(header::LOCATION),
                    said(header::ETAG),
                    said(header::CACHE_CONTROL),
                    said(header::VARY),
                    said(header::CONTENT_TYPE),
                    said(header::CONTENT_LENGTH),
                ];
                let b = axum::body::to_bytes(resp.into_body(), 1 << 16)
                    .await
                    .unwrap();
                (st, h, b.to_vec())
            }
        };
        let mut wrong = Vec::new();
        for method in [Method::GET, Method::HEAD] {
            for (path, want) in [
                ("/pp/simple/Hello/", Some("/pp/simple/hello/")),
                ("/pp/simple/hel.LO", Some("/pp/simple/hel-lo/")),
                ("/pp/simple/-/", None),
                ("/pp/files/_/hello-1.0.0.tar.gz", None),
            ] {
                let (st, h, _) = ask(method.clone(), path, None).await;
                let w = match want {
                    Some(to) => (StatusCode::PERMANENT_REDIRECT, Some(to.to_string())),
                    None => (StatusCode::NOT_FOUND, None),
                };
                if (st, h[0].clone()) != w {
                    wrong.push(format!("{method} {path}: {st} {:?}, {w:?} expected", h[0]));
                }
            }
        }
        let up_asked = asked.lock().unwrap().clone();
        if !up_asked.is_empty() {
            wrong.push(format!("the upstream asked for {up_asked:?}"));
        }
        let (st, h, body) = ask(Method::GET, "/pp/simple/hello/", None).await;
        let tag = format!("\"{}\"", pkgpod_base::Digest::of(&body).hex());
        if st != StatusCode::OK || h[1].as_ref() != Some(&tag) {
            wrong.push(format!("the page: {st} {h:?}, ETag {tag} expected"));
        }
        let (st, hh, b) = ask(Method::HEAD, "/pp/simple/hello/", None).await;
        if (st, &hh, b.len()) != (StatusCode::OK, &h, 0) {
            wrong.push(format!("its HEAD: {st} {hh:?} ({} bytes)", b.len()));
        }
        for method in [Method::GET, Method::HEAD] {
            for inm in [tag.clone(), format!("W/{tag}"), "*".into()] {
                let (st, got, b) = ask(method.clone(), "/pp/simple/hello/", Some(&inm)).await;
                // No type (the router says a length of 0, which the
                // connection leaves out of a 304).
                let got = &got[..5];
                let want = [None, h[1].clone(), h[2].clone(), h[3].clone(), None];
                if (st, got, b.len()) != (StatusCode::NOT_MODIFIED, &want[..], 0) {
                    wrong.push(format!(
                        "{method} If-None-Match {inm}: {st} {got:?} ({} bytes), 304 {want:?} expected",
                        b.len()
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn maven_requests() {
        let a = classify("maven", &v(&["org", "ex", "app", "1.0", "app-1.0.jar"])).unwrap();
        assert_eq!(
            (a.kind, a.name.as_str(), a.version.as_str(), a.count),
            (CacheKind::File, "org.ex:app", "1.0", true)
        );
        let a = classify(
            "maven",
            &v(&["org", "ex", "app", "1.0", "app-1.0.jar.sha1"]),
        )
        .unwrap();
        assert_eq!((a.kind, a.count), (CacheKind::File, false));
        let a = classify("maven", &v(&["org", "ex", "app", "1.0", "app-1.0.pom"])).unwrap();
        assert!(!a.count);
        let a = classify("maven", &v(&["org", "ex", "app", "maven-metadata.xml"])).unwrap();
        assert_eq!((a.kind, a.name.as_str()), (CacheKind::Meta, "org.ex:app"));
        let a = classify(
            "maven",
            &v(&[
                "org",
                "ex",
                "app",
                "1.1-SNAPSHOT",
                "maven-metadata.xml.sha1",
            ]),
        )
        .unwrap();
        assert_eq!((a.kind, a.name.as_str()), (CacheKind::Meta, "org.ex:app"));
        let a = classify(
            "maven",
            &v(&[
                "org",
                "ex",
                "app",
                "1.1-SNAPSHOT",
                "app-1.1-20260101.120000-1.jar",
            ]),
        )
        .unwrap();
        assert_eq!(a.kind, CacheKind::Meta);
        assert!(classify("maven", &v(&["org", "ex", "app", "1.0", "other-1.0.jar"])).is_none());
    }

    /// npm's packument and tarball of a package, a scoped one's too; a
    /// lone scope names no package (its upstream is not asked for it),
    /// and npm's own endpoints are not a package's.
    #[test]
    fn npm_requests() {
        let a = classify("npm", &v(&["@team", "lib"])).unwrap();
        assert_eq!(
            (a.kind, a.name.as_str(), a.path.as_str()),
            (CacheKind::Meta, "@team/lib", "@team%2Flib")
        );
        let a = classify("npm", &v(&["hello", "-", "hello-1.0.0.tgz"])).unwrap();
        assert_eq!(
            (a.kind, a.name.as_str(), a.version.as_str(), a.count),
            (CacheKind::File, "hello", "1.0.0", true)
        );
        for rel in [&["@first"][..], &["@"], &["-", "ping"]] {
            assert!(classify("npm", &v(rel)).is_none(), "{rel:?}");
        }
    }

    /// What each npm request is, as a proxy asks its upstream for it:
    /// its kind, package, cache path, version and whether it counts; the
    /// names encoded in the path (a scope's slash too), a tarball's
    /// version where its file is named after the package, and an empty
    /// segment a name as any other. The proxy's own (`-`), a lone scope
    /// and what is under a package but its tarballs are nothing to ask.
    /// A group's name of a package is its packument's path.
    #[test]
    fn npm_requests_table() {
        let file = CacheKind::File;
        let meta = CacheKind::Meta;
        // Kind, package, cache path, version, counted.
        type Is = (CacheKind, &'static str, &'static str, &'static str, bool);
        let rows: &[(&[&str], Option<Is>)] = &[
            (&["hello"], Some((meta, "hello", "hello", "", false))),
            (
                &["@team", "lib"],
                Some((meta, "@team/lib", "@team%2Flib", "", false)),
            ),
            (&["a b"], Some((meta, "a b", "a%20b", "", false))),
            (&["h%llo"], Some((meta, "h%llo", "h%25llo", "", false))),
            (&[""], Some((meta, "", "", "", false))),
            (&["@", ""], Some((meta, "@/", "@%2F", "", false))),
            (
                &["hello", "-", "hello-1.0.0.tgz"],
                Some((file, "hello", "hello/-/hello-1.0.0.tgz", "1.0.0", true)),
            ),
            (
                &["@team", "lib", "-", "lib-1.0.0.tgz"],
                Some((
                    file,
                    "@team/lib",
                    "@team%2Flib/-/lib-1.0.0.tgz",
                    "1.0.0",
                    true,
                )),
            ),
            (
                &["hello", "-", "other-1.0.0.tgz"],
                Some((file, "hello", "hello/-/other-1.0.0.tgz", "", true)),
            ),
            (
                &["hello", "-", "hello 1.tgz"],
                Some((file, "hello", "hello/-/hello%201.tgz", "", true)),
            ),
            (
                &["hello", "-", ".tgz"],
                Some((file, "hello", "hello/-/.tgz", "", true)),
            ),
            (&["hello", "-", "hello-1.0.0.tar"], None),
            (&["hello", "-", "hello-1.0.0.tgz", "x"], None),
            (&["hello", "1.0.0"], None),
            (&["hello", "-"], None),
            (&["@team", "lib", "1.0.0"], None),
            (&[], None),
            (&["-"], None),
            (&["-", "ping"], None),
            (&["-", "v1", "search"], None),
            (&["-", "package", "hello", "dist-tags"], None),
            (&["@"], None),
            (&["@first"], None),
            (&["-hello"], None),
        ];
        for (rel, want) in rows {
            let got = classify("npm", &v(rel)).map(|a| {
                assert_eq!((&a.url, &a.expect), (&None, &None), "{rel:?}");
                (a.kind, a.name, a.path, a.version, a.count)
            });
            let want = want.map(|(k, n, p, ver, c)| (k, n.into(), p.into(), ver.into(), c));
            assert_eq!(got, want, "{rel:?}");
        }
        for (name, doc) in [
            ("hello", "hello"),
            ("@team/lib", "@team%2Flib"),
            ("a b", "a%20b"),
            ("", ""),
        ] {
            assert_eq!(name_doc("npm", name).as_deref(), Some(doc), "{name}");
        }
        assert_eq!(
            accept("npm", &classify("npm", &v(&["hello"])).unwrap()),
            None
        );
    }

    /// npm's dist-tags of a package are asked for as its packument is (a
    /// scoped name's either way it is written: `@team%2flib` comes split
    /// as `@team/lib`); no other path under `-/package` is a package's
    /// tags, nor are a lone scope's or npm's own `-`.
    #[test]
    fn npm_dist_tags_are_a_packuments() {
        let packument = |rel: &[&str]| {
            let rel = v(rel);
            npm_dist_tags(&rel)
                .and_then(|n| classify("npm", n))
                .map(|a| (a.kind, a.name, a.path))
        };
        assert_eq!(
            packument(&["-", "package", "hello", "dist-tags"]),
            Some((CacheKind::Meta, "hello".into(), "hello".into()))
        );
        assert_eq!(
            packument(&["-", "package", "@team", "lib", "dist-tags"]),
            Some((CacheKind::Meta, "@team/lib".into(), "@team%2Flib".into()))
        );
        for rel in [
            &["-", "package", "hello"][..],
            &["-", "package", "dist-tags"],
            &["-", "package", "hello", "dist-tags", "latest"],
            &["-", "package", "hello", "x", "dist-tags"],
            &["-", "package", "@team", "dist-tags"],
            &["-", "package", "-", "dist-tags"],
            &["-", "-", "package", "hello", "dist-tags"],
            &["hello", "dist-tags"],
        ] {
            assert_eq!(packument(rel), None, "{rel:?}");
        }
    }

    #[test]
    fn go_requests() {
        let a = classify("go", &v(&["example.com", "greet", "@v", "v1.0.0.zip"])).unwrap();
        assert_eq!(a.kind, CacheKind::File);
        assert_eq!(
            (a.name.as_str(), a.version.as_str(), a.count),
            ("example.com/greet", "v1.0.0", true)
        );
        assert_eq!(a.path, "example.com/greet/@v/v1.0.0.zip");
        let a = classify("go", &v(&["example.com", "greet", "@v", "list"])).unwrap();
        assert_eq!(a.kind, CacheKind::Meta);
        assert_eq!(
            classify("go", &v(&["example.com", "greet", "@latest"]))
                .unwrap()
                .kind,
            CacheKind::Meta
        );
        assert!(classify("go", &v(&["example.com", "greet", "@v", "v1.0.0.exe"])).is_none());
        assert!(classify("go", &v(&["@v", "list"])).is_none());
        let up = Upstream {
            base: String::new(),
            ttl: 0,
            max: 0,
            exclude: v(&["example.com/internal/*", "corp.example/x"]),
        };
        assert!(up.excluded("example.com/internal/tool") && up.excluded("corp.example/x"));
        assert!(!up.excluded("corp.example/xy") && !up.excluded("example.com/greet"));
    }

    /// A module path holds no '@': a go proxy takes a label before @v or
    /// @latest, at any place, for no module (a 404, nothing asked of the
    /// upstream), and a group asking a proxy member whether it has one
    /// asks its upstream nothing either.
    #[test]
    fn go_labels_name_no_module() {
        for p in [
            "@x/example.com/hello/@v/list",
            "@x/example.com/hello/@latest",
            "@x/example.com/hello/@v/v1.0.0.zip",
            "example.com/@x/hello/@v/v1.0.0.info",
            "example.com/hello/@x/@v/list",
            "@x/@latest",
        ] {
            let rel: Vec<&str> = p.split('/').collect();
            assert!(classify("go", &v(&rel)).is_none(), "{p} names a module");
        }
        for name in ["@x/example.com/hello", "example.com/@x/hello", "@x"] {
            assert_eq!(name_doc("go", name), None, "{name} names a module");
        }
        let a = classify("go", &v(&["example.com", "hello", "@v", "list"])).unwrap();
        assert_eq!(a.name, "example.com/hello");
        assert_eq!(
            name_doc("go", "example.com/hello").as_deref(),
            Some("example.com/hello/@v/list")
        );
    }

    /// A cargo proxy's download is kept under its path with each segment
    /// encoded, as every other path is, and is asked for at the dl the
    /// upstream's config.json names with the name and version encoded
    /// too: a '#' or '?' in a version does not cut the URL short.
    #[test]
    fn cargo_downloads_are_asked_for_encoded() {
        let a = classify(
            "cargo",
            &v(&[
                "api",
                "v1",
                "crates",
                "Hello_pod",
                "1.0.0+b#x?y",
                "download",
            ]),
        )
        .unwrap();
        assert_eq!(
            (a.path.as_str(), a.name.as_str(), a.version.as_str()),
            (
                "api/v1/crates/hello_pod/1.0.0+b%23x%3Fy/download",
                "hello_pod",
                "1.0.0+b#x?y"
            )
        );
        let at = |dl: &str| cargo_dl(dl, "he/ll/hello_pod", "hello_pod", "1.0.0+b#x?y", "c0ffee");
        for (dl, want) in [
            (
                "https://up/dl",
                "https://up/dl/hello_pod/1.0.0+b%23x%3Fy/download",
            ),
            (
                "https://up/dl/",
                "https://up/dl/hello_pod/1.0.0+b%23x%3Fy/download",
            ),
            (
                "https://up/{prefix}/{lowerprefix}/{crate}/{crate}-{version}.crate?s={sha256-checksum}",
                "https://up/he/ll/he/ll/hello_pod/hello_pod-1.0.0+b%23x%3Fy.crate?s=c0ffee",
            ),
        ] {
            assert_eq!(at(dl), want, "{dl}");
        }
    }

    /// A cargo name that is not a crate name (one not ASCII, which an
    /// index path cut by bytes would split inside a character; a '?',
    /// a newline, a leading digit, a device name) names no index file
    /// and no download at a proxy, and a group asking a proxy member
    /// for it asks nothing.
    #[test]
    fn cargo_names_that_are_no_crate_names_name_nothing() {
        for (name, at) in [
            ("éa", &["3", "é"][..]),
            ("aéb", &["a", "b"][..]),
            ("éab", &["é", "ab"][..]),
            ("a?b", &["3", "a"][..]),
            ("he\nllo", &["he", "\nl"][..]),
            ("1abc", &["1a", "bc"][..]),
            ("nul", &["3", "n"][..]),
        ] {
            let mut index = vec!["index"];
            index.extend_from_slice(at);
            index.push(name);
            assert_eq!(classify("cargo", &v(&index)), None, "{name:?}: index");
            let dl = ["api", "v1", "crates", name, "1.0.0", "download"];
            assert_eq!(classify("cargo", &v(&dl)), None, "{name:?}: download");
            assert_eq!(name_doc("cargo", name), None, "{name:?}: a group's lookup");
        }
    }

    /// A group asks a proxy member for a package at the path the proxy
    /// keeps its own request for it under, each segment encoded as a
    /// request's is: one cache row, and no byte of the name raw in the
    /// upstream's URL. (A cargo name is a crate name, which encoding
    /// leaves as it is; one that is not names nothing, as
    /// cargo_names_that_are_no_crate_names_name_nothing says.)
    #[test]
    fn a_proxy_keys_a_group_s_lookup_as_its_own_request() {
        for (format, rel, name, path) in [
            (
                "maven",
                &["org", "a?b", "hello", "maven-metadata.xml"][..],
                "org/a?b/hello",
                "org/a%3Fb/hello/maven-metadata.xml",
            ),
            (
                "pypi",
                &["simple", "He\nllo"][..],
                "he\nllo",
                "simple/he%0Allo/",
            ),
            (
                "cargo",
                &["index", "he", "ll", "hello_pod"][..],
                "hello_pod",
                "index/he/ll/hello_pod",
            ),
        ] {
            let a = classify(format, &v(rel)).unwrap();
            assert_eq!(a.path, path, "{format}: the proxy's own request");
            assert_eq!(
                name_doc(format, name).as_deref(),
                Some(path),
                "{format}: a group's lookup"
            );
        }
    }

    /// A proxy asks its upstream for a name as it was asked, encoded: a
    /// newline is not dropped (asking for another name), a '?' or '#'
    /// does not cut the path, a '%' is not read again. A pypi project's
    /// page, for itself or for a file, a cargo download of a version its
    /// index has, and what a group asks a pypi or maven member for. A
    /// cargo name that is not a crate name (a '?' or a newline in it) is
    /// not asked for at all: not by the proxy, for itself or for a
    /// download, nor by a group of it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_proxy_asks_its_upstream_for_names_encoded() {
        let (_d, app) = app();
        let asked = Arc::new(Mutex::new(Vec::<String>::new()));
        let asked2 = asked.clone();
        let at = Arc::new(OnceLock::<String>::new());
        let at2 = at.clone();
        let up = stub(move |_, path, c| {
            asked2.lock().unwrap().push(path.to_string());
            if path == "/cargo/config.json" {
                let dl = format!("{}cargo/dl", at2.get().cloned().unwrap_or_default());
                return reply(c, "200 OK", json!({ "dl": dl }).to_string().as_bytes());
            }
            if path == "/cargo/he/ll/hello" {
                let line = json!({"name": "hello", "vers": "1.0.0#x", "cksum": "0".repeat(64)});
                return reply(c, "200 OK", format!("{line}\n").as_bytes());
            }
            reply(c, "404 Not Found", b"")
        });
        at.set(up.clone()).unwrap();
        for (p, g, f) in [
            ("pyp", "gpy", "pypi"),
            ("mvp", "gmv", "maven"),
            ("cgp", "gcg", "cargo"),
        ] {
            proxy_repo(&app, p, f, &format!("{up}{f}/"));
            let g = pkgpod_engine::NewRepo {
                name: g.into(),
                format: f.into(),
                kind: pkgpod_engine::Kind::Group,
                storage: None,
                settings: json!({"members": [p], "public": true}),
            };
            app.engine.create_repo(g, "test").unwrap();
        }
        let mut bad = Vec::new();
        for (path, want) in [
            ("/pyp/simple/he%0Allo/", "/pypi/he%0Allo/"),
            ("/pyp/simple/a%3Fb/", "/pypi/a%3Fb/"),
            ("/pyp/files/c%23d/c-1.0.tar.gz", "/pypi/c%23d/"),
            ("/gpy/simple/e%25f/", "/pypi/e%25f/"),
            (
                "/gmv/org/a%3Fb/hello/maven-metadata.xml",
                "/maven/org/a%3Fb/hello/maven-metadata.xml",
            ),
            (
                "/cgp/api/v1/crates/hello/1.0.0%23x/download",
                "/cargo/dl/hello/1.0.0%23x/download",
            ),
        ] {
            asked.lock().unwrap().clear();
            let (st, _) = get(&app, path).await;
            let got = asked.lock().unwrap().clone();
            if st != 404 || !got.iter().any(|p| p == want) {
                bad.push(format!("{path}: {st}, asked {got:?}, not {want}"));
            }
        }
        for path in [
            "/cgp/index/a%3F/b%3F/a%3Fb%3Fc",
            "/gcg/index/he/%0Al/he%0Allo",
            "/gcg/api/v1/crates/he%0Allo/1.0.0/download",
            "/cgp/api/v1/crates/x%0Ay/1.0.0/download",
        ] {
            asked.lock().unwrap().clear();
            let (st, _) = get(&app, path).await;
            let got = asked.lock().unwrap().clone();
            if st != 404 || !got.is_empty() {
                bad.push(format!("{path}: {st}, asked {got:?}, not nothing"));
            }
        }
        assert!(bad.is_empty(), "{bad:#?}");
    }

    /// A prefetch reads its paths as a request's are read: an encoded
    /// slash separates and empty segments go, and a path the server
    /// refuses (a '.' or '..' segment, a NUL, a backslash, bytes not
    /// UTF-8) is refused, asking the upstream nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_proxy_prefetch_reads_paths_as_requests_are_read() {
        let (_d, app) = app();
        let asked = Arc::new(Mutex::new(Vec::<String>::new()));
        let asked2 = asked.clone();
        let up = stub(move |_, path, c| {
            asked2.lock().unwrap().push(path.to_string());
            reply(c, "404 Not Found", b"")
        });
        let go = proxy_repo(&app, "pfgo", "go", &format!("{up}go/"));
        let files = proxy_repo(&app, "pffiles", "files", &format!("{up}files/"));
        let none = "not a file or document of this format";
        let refused = "not a path: '.', '..', a NUL, a backslash or bytes not UTF-8 in it";
        let state = |got: Vec<Value>| -> Vec<(String, String)> {
            got.iter()
                .map(|g| {
                    let s = |k: &str| g[k].as_str().unwrap().to_string();
                    (s("path"), s("state"))
                })
                .collect()
        };
        for (r, cases) in [
            (
                &go,
                &[
                    // A label once the encoded slash separates: no module.
                    ("example.com%2F@x/hello/@v/list", none),
                    ("example.com/../hello/@v/list", refused),
                    ("example.com/%2e%2e/hello/@v/list", refused),
                    ("./example.com/hello/@v/list", refused),
                    ("example.com/a%00b/@v/list", refused),
                    ("example.com/a%5Cb/@v/list", refused),
                    ("example.com/%FF/@v/list", refused),
                ][..],
            ),
            (&files, &[("../x", refused), ("a/%2E/b", refused)][..]),
        ] {
            let paths: Vec<String> = cases.iter().map(|c| c.0.to_string()).collect();
            let want: Vec<(String, String)> = cases
                .iter()
                .map(|(p, s)| (p.to_string(), s.to_string()))
                .collect();
            assert_eq!(state(prefetch(&app, r, &paths).await.unwrap()), want);
        }
        assert_eq!(*asked.lock().unwrap(), Vec::<String>::new(), "asked");
        // Read as the server reads a request: the same module.
        let paths = v(&[
            "example.com%2Fhello/@v/list",
            "/example.com//hello/@v/list/",
        ]);
        let path = "example.com/hello/@v/list";
        assert_eq!(
            state(prefetch(&app, &go, &paths).await.unwrap()),
            vec![(path.to_string(), "not upstream".to_string()); 2]
        );
        let got = asked.lock().unwrap().clone();
        assert!(
            !got.is_empty() && got.iter().all(|p| p == "/go/example.com/hello/@v/list"),
            "{got:?}"
        );
    }

    /// An app of its own, in a directory that goes with it.
    pub(crate) fn app() -> (tempfile::TempDir, Arc<App>) {
        let d = tempfile::tempdir().unwrap();
        let app = App::open(crate::Config {
            data_dir: d.path().join("data"),
            ..Default::default()
        })
        .unwrap();
        (d, app)
    }

    /// A public proxy `name` of `upstream`, whose metadata is old at once.
    pub(crate) fn proxy_repo(app: &App, name: &str, format: &str, upstream: &str) -> RepoInfo {
        let n = pkgpod_engine::NewRepo {
            name: name.into(),
            format: format.into(),
            kind: pkgpod_engine::Kind::Proxy,
            storage: None,
            settings: json!({"upstream": upstream, "metadata_minutes": 0, "public": true}),
        };
        app.engine.create_repo(n, "test").unwrap()
    }

    /// A stand-in upstream at the address returned: `answer` writes the
    /// reply to the `n`th request (from 1) for a path.
    pub(crate) fn stub(
        answer: impl Fn(usize, &str, &mut std::net::TcpStream) + Send + Sync + 'static,
    ) -> String {
        use std::io::BufRead;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let answer = Arc::new(answer);
        let asked = Arc::new(Mutex::new(HashMap::<String, usize>::new()));
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let (answer, asked) = (answer.clone(), asked.clone());
                std::thread::spawn(move || {
                    let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                    let mut line = String::new();
                    if r.read_line(&mut line).is_err() {
                        return;
                    }
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).is_err() || h.trim().is_empty() {
                            break;
                        }
                    }
                    let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                    let n = {
                        let mut a = asked.lock().unwrap();
                        let n = a.entry(path.clone()).or_default();
                        *n += 1;
                        *n
                    };
                    answer(n, &path, &mut c);
                });
            }
        });
        format!("http://127.0.0.1:{port}/")
    }

    /// Writes a whole reply: `head` is its status and header lines.
    pub(crate) fn reply(c: &mut std::net::TcpStream, head: &str, body: &[u8]) {
        use std::io::Write;
        let _ = c.write_all(
            format!(
                "HTTP/1.1 {head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        );
        let _ = c.write_all(body);
    }

    /// What the server answers to GET `path`: status and body.
    pub(crate) async fn get(app: &Arc<App>, path: &str) -> (u16, Vec<u8>) {
        use tower::ServiceExt;
        let req = axum::http::Request::builder()
            .uri(path)
            .header(header::HOST, "localhost")
            .body(Body::empty())
            .unwrap();
        let resp = crate::serving::router(app.clone())
            .oneshot(req)
            .await
            .unwrap();
        let st = resp.status().as_u16();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
        (st, body.unwrap().to_vec())
    }

    /// What the server answers to `method` `path`: status, the length it
    /// says (if it says one) and the body.
    async fn fetch(app: &Arc<App>, method: Method, path: &str) -> (u16, Option<String>, Vec<u8>) {
        use tower::ServiceExt;
        let req = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "localhost")
            .body(Body::empty())
            .unwrap();
        let resp = crate::serving::router(app.clone())
            .oneshot(req)
            .await
            .unwrap();
        let st = resp.status().as_u16();
        let len = resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .map(|v| v.to_str().unwrap().to_string());
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
        (st, len, body.unwrap().to_vec())
    }

    /// Whether proxy `repo` holds a path for a late answer.
    pub(crate) fn holds(repo: &str) -> bool {
        late().lock().unwrap().iter().any(|(r, _)| r == repo)
    }

    /// What the upstream sends late for a kept file that could not be
    /// kept (larger than any file kept, or the store refusing it) is not
    /// read on to its end, and its path is not held meanwhile.
    #[tokio::test(flavor = "multi_thread")]
    async fn late_files_that_cannot_be_kept_are_not_read() {
        use std::time::Instant;
        for (name, length) in [("late-big", Some(MAX_FILE + 1)), ("late-refused", None)] {
            let (_d, app) = app();
            // How long after its header the late answer was cut off.
            let cut = Arc::new(Mutex::new(None));
            let cut2 = cut.clone();
            let up = stub(move |n, _, c| {
                use std::io::Write;
                if n == 1 {
                    return reply(c, "200 OK\r\nETag: \"o\"", b"OLD");
                }
                std::thread::sleep(Duration::from_secs(6));
                let mut head =
                    "HTTP/1.1 200 OK\r\nETag: \"n\"\r\nConnection: close\r\n".to_string();
                if let Some(n) = length {
                    head += &format!("Content-Length: {n}\r\n");
                }
                head += "\r\n";
                let t = Instant::now();
                let _ = c.write_all(head.as_bytes());
                // Slowly, for half a minute at most.
                while t.elapsed() < Duration::from_secs(30) {
                    if c.write_all(&[0; 64 << 10]).is_err() {
                        *cut2.lock().unwrap() = Some(t.elapsed());
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            });
            let r = proxy_repo(&app, name, "files", &up);
            let path = format!("/{name}/f.txt");
            assert_eq!(get(&app, &path).await, (200, b"OLD".to_vec()), "{name}");
            if length.is_none() {
                // The store cannot start a file.
                let tmp = r.storage_path.join("store").join("tmp");
                std::fs::remove_dir_all(&tmp).unwrap();
                std::fs::write(&tmp, "").unwrap();
            }
            let t = Instant::now();
            assert_eq!(get(&app, &path).await, (200, b"OLD".to_vec()), "{name}");
            assert!(t.elapsed() < Duration::from_secs(6), "{name}");
            while cut.lock().unwrap().is_none() {
                assert!(
                    t.elapsed() < Duration::from_secs(20),
                    "{name}: the late answer is read on"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(
                cut.lock().unwrap().unwrap() < Duration::from_secs(5),
                "{name}"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(!holds(name), "{name}: the path is held");
        }
    }

    /// A late answer is not kept over one that a request made after it
    /// kept first (a node lagging behind a balancer): what is served then
    /// is the newer one, also when it was kept in the second the late
    /// one was asked in.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_late_answer_does_not_replace_a_newer_one() {
        for (name, gap) in [("late-race", 2000), ("late-race-same", 100)] {
            let (_d, app) = app();
            let answered = Arc::new(Mutex::new(false));
            let answered2 = answered.clone();
            let up = stub(move |n, path, c| {
                if path != "/example.com/m/@v/list" {
                    return reply(c, "404 Not Found", b"");
                }
                match n {
                    1 => reply(c, "200 OK", b"v1.0.0\n"),
                    2 => {
                        std::thread::sleep(Duration::from_secs(8));
                        reply(c, "200 OK", b"OLD-A\n");
                        *answered2.lock().unwrap() = true;
                    }
                    3 => reply(c, "200 OK", b"NEW-B\n"),
                    // Not there: what is kept is served.
                    _ => reply(c, "503 Service Unavailable", b""),
                }
            });
            proxy_repo(&app, name, "go", &up);
            let path = format!("/{name}/example.com/m/@v/list");
            assert_eq!(get(&app, &path).await.1, b"v1.0.0\n");
            // A is asked early in a second after the first was kept.
            let ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_millis();
            tokio::time::sleep(Duration::from_millis(1050 - ms as u64)).await;
            let (app2, path2) = (app.clone(), path.clone());
            let a = tokio::spawn(async move { get(&app2, &path2).await });
            tokio::time::sleep(Duration::from_millis(gap)).await;
            assert_eq!(get(&app, &path).await.1, b"NEW-B\n", "{name}");
            assert_eq!(a.await.unwrap().1, b"v1.0.0\n", "{name}");
            let t = std::time::Instant::now();
            while !*answered.lock().unwrap() || holds(name) {
                assert!(
                    t.elapsed() < Duration::from_secs(20),
                    "{name}: no late answer"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert_eq!(get(&app, &path).await, (200, b"NEW-B\n".to_vec()), "{name}");
        }
    }

    /// A late answer whose body is slow to come holds its path a minute
    /// at most, as promised: then the upstream is asked again.
    #[tokio::test(start_paused = true)]
    async fn a_late_answer_holds_its_path_a_minute_at_most() {
        let headers = tokio::time::sleep(STALE_WAIT + Duration::from_secs(1));
        let then = |()| async {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            true
        };
        assert!(waited("late-hold", "f", headers, then).await.is_none());
        assert!(holds("late-hold"));
        tokio::time::sleep(Duration::from_secs(QUIET_SECS as u64 + 1)).await;
        assert!(!holds("late-hold"), "held while the body comes");
    }

    /// A proxy's HEAD says the length its GET has, and sends no body:
    /// each format's documents and files, before they are kept and
    /// after, read directly or through a group, and a files proxy's
    /// directory. A file not kept whose upstream says no length says
    /// none, as its GET (streamed as it comes) says none, not 0.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_proxy_head_says_the_get_s_length() {
        let (_d, app) = app();
        // The stub's own address, for the URLs its documents give.
        let at = Arc::new(OnceLock::<String>::new());
        let at2 = at.clone();
        let up = stub(move |_, path, c| {
            let base = at2.get().cloned().unwrap_or_default();
            let tgz = format!("{base}npm/hello/-/hello-1.0.0.tgz");
            let body = match path {
                "/npm/hello" => json!({
                    "name": "hello",
                    "dist-tags": {"latest": "1.0.0"},
                    "versions": {"1.0.0": {"name": "hello", "version": "1.0.0",
                                           "dist": {"tarball": tgz}}},
                })
                .to_string(),
                "/npm/hello/-/hello-1.0.0.tgz" => "hello tarball".into(),
                "/pypi/hello/" => json!({
                    "meta": {"api-version": "1.0"},
                    "name": "hello",
                    "files": [{"filename": "hello-1.0.0.tar.gz", "url": "hello-1.0.0.tar.gz",
                               "hashes": {}}],
                })
                .to_string(),
                "/pypi/hello/hello-1.0.0.tar.gz" => "hello sdist".into(),
                "/go/example.com/hello/@v/list" => "v1.0.0\n".into(),
                "/go/example.com/hello/@v/v1.0.0.mod" => "module example.com/hello\n".into(),
                "/maven/org/acme/hello/maven-metadata.xml" => {
                    "<metadata><groupId>org.acme</groupId><artifactId>hello</artifactId></metadata>\n"
                        .into()
                }
                "/maven/org/acme/hello/1.0.0/hello-1.0.0.jar" => "hello jar".into(),
                "/cargo/config.json" => json!({"dl": format!("{base}cargo/dl")}).to_string(),
                "/cargo/he/ll/hello" => {
                    "{\"name\":\"hello\",\"vers\":\"1.0.0\",\"deps\":[],\"features\":{}}\n".into()
                }
                "/cargo/dl/hello/1.0.0/download" => "hello crate".into(),
                "/files/a.txt" => "hello file\n".into(),
                "/files/dir/" => "<a href=\"a.txt\">a.txt</a>\n".into(),
                "/files/nolen.txt" => {
                    // No length, by HEAD or GET: the body ends with the
                    // connection.
                    use std::io::Write;
                    let _ = c.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nno length\n");
                    return;
                }
                _ => return reply(c, "404 Not Found", b""),
            };
            reply(c, "200 OK", body.as_bytes())
        });
        at.set(up.clone()).unwrap();
        for f in ["npm", "pypi", "go", "maven", "cargo", "files"] {
            proxy_repo(&app, &format!("p{f}"), f, &format!("{up}{f}/"));
        }
        let g = pkgpod_engine::NewRepo {
            name: "gnpm".into(),
            format: "npm".into(),
            kind: pkgpod_engine::Kind::Group,
            storage: None,
            settings: json!({"members": ["pnpm"], "public": true}),
        };
        app.engine.create_repo(g, "test").unwrap();
        let mut bad = Vec::new();
        for path in [
            "/pnpm/hello",
            "/pnpm/hello/-/hello-1.0.0.tgz",
            "/gnpm/hello",
            "/ppypi/simple/hello/",
            "/ppypi/files/hello/hello-1.0.0.tar.gz",
            "/pgo/example.com/hello/@v/list",
            "/pgo/example.com/hello/@v/v1.0.0.mod",
            "/pmaven/org/acme/hello/maven-metadata.xml",
            "/pmaven/org/acme/hello/1.0.0/hello-1.0.0.jar",
            "/pcargo/index/he/ll/hello",
            "/pcargo/api/v1/crates/hello/1.0.0/download",
            "/pfiles/a.txt",
            "/pfiles/dir/",
            "/pfiles/nolen.txt",
        ] {
            // Not kept yet, then kept (a file not kept is asked of the
            // upstream by HEAD).
            let first = fetch(&app, Method::HEAD, path).await;
            let (st, len, body) = fetch(&app, Method::GET, path).await;
            assert_eq!(st, 200, "GET {path}: {}", String::from_utf8_lossy(&body));
            assert!(!body.is_empty(), "GET {path}");
            let then = fetch(&app, Method::HEAD, path).await;
            // The file of no length: its GET says none, and so does its
            // HEAD until it is kept (then it is served as any kept file).
            let n = Some(body.len().to_string());
            let unsaid = (path == "/pfiles/nolen.txt").then_some(None);
            assert_eq!(len, unsaid.clone().unwrap_or(n.clone()), "GET {path}");
            for (when, h, n) in [
                ("before", first, unsaid.unwrap_or(n.clone())),
                ("after", then, n),
            ] {
                if h != (200, n, Vec::new()) {
                    bad.push(format!("HEAD {path} {when}: {h:?}, GET {}", body.len()));
                }
            }
        }
        assert!(bad.is_empty(), "{bad:#?}");
    }
}
