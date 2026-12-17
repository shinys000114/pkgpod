// SPDX-License-Identifier: AGPL-3.0-only
//! Registry read-through. A fill is not a publication. Explicit and scheduled
//! source syncs checkpoint the current working set and expire mutable indexes.
mod composer;
mod conan;
mod galaxy;
mod language;
mod swift;
mod terraform;
use super::{ApiResult, Remote, guide, internal, upstream};
use crate::App;
use futures_util::TryStreamExt;
use pkgpod_model::{Entry, Error, valid_path};
use pkgpod_sqlite::registry_cache::RegistryMount;
use reqwest::{StatusCode, Url};
use serde_json::{Value, json};
use std::{
    hash::{DefaultHasher, Hash, Hasher},
    io,
};

const INDEX: u64 = 16 << 20;
const BODY: u64 = 256 << 20;
const PYPI: &str = "application/vnd.pypi.simple.v1+json";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Index,
    Object,
    Supplement, // Metadata such as signatures can change independently of a revision.
    Config,
    Page,
    SwiftRelease,
}
impl Kind {
    fn mutable(self) -> bool {
        !matches!(self, Self::Object | Self::SwiftRelease)
    }
}

fn part(v: &str) -> bool {
    !v.is_empty()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}

fn classify(format: &str, path: &str) -> Option<Kind> {
    use Kind::*;
    if !valid_path(path) || path.contains(['?', '#', '%']) {
        return None;
    }
    let pieces: Vec<_> = path.split('/').collect();
    let last = pieces.last().copied()?;
    match format {
        "files" if !path.contains(':') => Some(Supplement),
        "composer" => composer::classify(&pieces),
        "galaxy" => galaxy::classify(&pieces),
        "swift" => swift::classify(&pieces),
        "conan" => conan::classify(&pieces),
        "terraform" => terraform::classify(&pieces),
        "pub" | "nuget" | "gems" => language::classify(format, &pieces),
        "pypi" => match pieces.as_slice() {
            ["simple", "index.json"] | ["simple", _, "index.json"] => Some(Index),
            ["simple", "index.html"] | ["simple", _, "index.html"] => Some(Page),
            ["packages", ..]
                if [
                    ".whl",
                    ".zip",
                    ".tar.gz",
                    ".tar.bz2",
                    ".tar.xz",
                    ".metadata",
                ]
                .iter()
                .any(|x| last.ends_with(x)) =>
            {
                Some(Object)
            }
            _ => None,
        },
        "npm" => {
            let base = if pieces[0].starts_with('@') && part(&pieces[0][1..]) {
                1
            } else {
                0
            };
            let rest = &pieces[base..];
            if !part(rest.first()?) || rest[0].starts_with(['.', '-']) {
                return None;
            }
            match rest {
                [_] => Some(Index),
                [_, "-", tar] if tar.ends_with(".tgz") && part(tar) => Some(Object),
                _ => None,
            }
        }
        "cargo" => match pieces.as_slice() {
            ["config.json"] => Some(Config),
            ["crates", name, version, "download"] if part(name) && part(version) => Some(Object),
            ["1", name] if name.len() == 1 && part(name) => Some(Index),
            ["2", name] if name.len() == 2 && part(name) => Some(Index),
            ["3", p, name]
                if name.len() == 3 && part(name) && name.starts_with(p) && p.len() == 1 =>
            {
                Some(Index)
            }
            [a, b, name]
                if a.len() == 2
                    && b.len() == 2
                    && part(name)
                    && name.starts_with(&format!("{a}{b}")) =>
            {
                Some(Index)
            }
            _ => None,
        },
        "go" if path.ends_with("/@latest") || path.ends_with("/@v/list") => Some(Index),
        "go" if pieces.len() >= 3 && pieces[pieces.len() - 2] == "@v" && part(last) => {
            if last.ends_with(".zip") || last.ends_with(".mod") {
                Some(Object)
            } else if last.ends_with(".info") {
                Some(Index)
            } else {
                None
            }
        }
        "maven" if pieces.len() >= 3 && pieces.iter().all(|p| part(p)) => {
            let bare = last
                .rsplit_once('.')
                .filter(|(_, suffix)| {
                    matches!(*suffix, "md5" | "sha1" | "sha256" | "sha512" | "asc")
                })
                .map_or(last, |(p, _)| p);
            if bare == "maven-metadata.xml" {
                Some(Index)
            } else if pieces.len() >= 4
                && bare.rsplit_once('.').is_some_and(|(_, ext)| {
                    matches!(
                        ext,
                        "jar"
                            | "pom"
                            | "war"
                            | "ear"
                            | "aar"
                            | "zip"
                            | "module"
                            | "xml"
                            | "gz"
                            | "klib"
                            | "apk"
                    )
                })
            {
                Some(if path.contains("-SNAPSHOT/") {
                    Index
                } else {
                    Object
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn page(doc: &Value, base: &str) -> ApiResult<Vec<u8>> {
    let mut html = String::from("<!doctype html><html><body>\n");
    if let Some(projects) = doc["projects"].as_array() {
        for project in projects {
            let name = project["name"]
                .as_str()
                .filter(|s| part(s) && valid_path(s))
                .ok_or_else(|| upstream("Invalid Simple API project"))?;
            html.push_str(&format!("<a href=\"{name}/\">{name}</a>\n"));
        }
    } else {
        for file in doc["files"]
            .as_array()
            .ok_or_else(|| upstream("Missing Simple API files"))?
        {
            let name = file["filename"]
                .as_str()
                .ok_or_else(|| upstream("Missing filename"))?;
            let url = file["url"]
                .as_str()
                .filter(|s| s.starts_with(base))
                .ok_or_else(|| upstream("Missing download URL"))?;
            let mut href = escape(url);
            if let Some(hash) = file["hashes"]["sha256"].as_str() {
                href.push_str(&format!("#sha256={}", escape(hash)));
            }
            html.push_str(&format!("<a href=\"{href}\""));
            if let Some(v) = file["requires-python"].as_str() {
                html.push_str(&format!(" data-requires-python=\"{}\"", escape(v)));
            }
            if let Some(v) = file
                .get("yanked")
                .filter(|v| v.is_string() || v.as_bool() == Some(true))
            {
                html.push_str(&format!(
                    " data-yanked=\"{}\"",
                    escape(v.as_str().unwrap_or(""))
                ));
            }
            html.push_str(&format!(">{}</a>\n", escape(name)));
            if html.len() as u64 > INDEX {
                return Err(upstream("Simple page exceeds 16 MiB"));
            }
        }
    }
    html.push_str("</body></html>\n");
    Ok(html.into_bytes())
}

fn rewrite(
    origin: &Url,
    request: &Url,
    base: &str,
    format: &str,
    doc: &mut Value,
) -> ApiResult<()> {
    let link = |v: &mut Value| -> ApiResult<()> {
        let url = v
            .as_str()
            .and_then(|v| request.join(v).ok())
            .ok_or_else(|| upstream("Missing archive URL"))?;
        let relative = url
            .as_str()
            .strip_prefix(origin.as_str())
            .or_else(|| {
                (format == "pypi" && origin.as_str() == "https://pypi.org/")
                    .then(|| url.as_str().strip_prefix("https://files.pythonhosted.org/"))
                    .flatten()
            })
            .ok_or_else(|| upstream("Archive URL outside the configured registry"))?;
        let raw = relative.split('#').next().unwrap_or_default();
        let path = percent_encoding::percent_decode_str(raw)
            .decode_utf8()
            .map_err(|_| upstream("Invalid archive URL"))?;
        if classify(format, &path) != Some(Kind::Object) {
            return Err(upstream("Unsupported archive path"));
        }
        *v = Value::String(format!("{base}{raw}"));
        Ok(())
    };
    if format == "composer" {
        return composer::rewrite(origin, request, base, doc, link);
    }
    if format == "swift" {
        return swift::rewrite(origin, request, base, doc);
    }
    if format == "nuget" {
        return language::nuget(origin, request, base, doc);
    }
    if format == "pub" {
        return language::pub_index(doc, link);
    }
    if format == "npm" {
        for v in doc["versions"]
            .as_object_mut()
            .ok_or_else(|| upstream("Missing npm versions"))?
            .values_mut()
        {
            let url = v
                .pointer_mut("/dist/tarball")
                .ok_or_else(|| upstream("Missing npm tarball"))?;
            link(url)?;
        }
    } else if let Some(files) = doc["files"].as_array_mut() {
        for file in files {
            link(
                file.get_mut("url")
                    .ok_or_else(|| upstream("Missing file URL"))?,
            )?;
        }
    } else if !doc["projects"].is_array() {
        return Err(upstream("Missing Simple API index"));
    }
    Ok(())
}

async fn fetch(
    app: &App,
    mount: &RegistryMount,
    path: &str,
    kind: Kind,
    query: &[(&str, String)],
) -> ApiResult<Entry> {
    let remote = &app.remote;
    let input = &mount.input;
    let c = &input.config;
    let format = c.format.as_str();
    let base = format!("{}://{}/{}", app.scheme, c.host, guide::prefix(c));
    let origin = remote.approved(&input.url)?;
    let _permit = remote.requests.acquire().await.map_err(internal)?;
    let blob = if format == "galaxy" && kind == Kind::Index {
        let data = galaxy::index(remote, origin, base, path).await?;
        if data.len() as u64 > INDEX {
            return Err(upstream("Galaxy index exceeds 16 MiB"));
        }
        app.store.put(data.as_slice(), INDEX).await?
    } else if kind == Kind::Config {
        let api = if c.prefix.is_empty() {
            format!("{base}-/cargo")
        } else {
            base.trim_end_matches('/').to_owned()
        };
        let config = json!({"dl":format!("{base}crates"), "api":api}).to_string();
        app.store.put(config.as_bytes(), INDEX).await?
    } else {
        let directory = format == "pypi" && kind.mutable();
        let mut name = if directory {
            path.rsplit_once('/').unwrap().0
        } else {
            path
        };
        let mut url = origin.clone();
        if format == "cargo" && kind == Kind::Object && input.url == "https://index.crates.io/" {
            url = remote.approved("https://static.crates.io/crates/")?;
            name = name.strip_prefix("crates/").unwrap();
        }
        if format == "pypi" && kind == Kind::Object && input.url == "https://pypi.org/" {
            url = remote.approved("https://files.pythonhosted.org/")?;
        }
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| upstream("Invalid registry base"))?;
        segments.pop_if_empty();
        if format == "npm" && name.starts_with('@') && kind == Kind::Index {
            segments.push(name);
        } else {
            segments.extend(name.split('/'));
        }
        if directory {
            segments.push("");
        }
        drop(segments);
        if format == "swift" {
            swift::request_url(&mut url, path)?;
        }
        if !query.is_empty() {
            url.query_pairs_mut()
                .extend_pairs(query.iter().map(|(key, value)| (*key, value.as_str())));
        }
        let mut response = remote
            .client
            .get(url.clone())
            .header(
                "Accept",
                if directory {
                    PYPI
                } else if format == "swift" {
                    swift::accept(path)
                } else if format == "pub" && kind == Kind::Index {
                    "application/vnd.pub.v2+json"
                } else {
                    "*/*"
                },
            )
            .send()
            .await
            .map_err(|_| upstream("Registry request failed"))?;
        if matches!(response.status(), StatusCode::NOT_FOUND | StatusCode::GONE) {
            return Err(Error::NotFound.into());
        }
        if response.status() != StatusCode::OK {
            return Err(upstream(format!("Registry returned {}", response.status())));
        }
        let conan_index = format == "conan" && path != "v1/ping" && kind == Kind::Index;
        if format == "swift"
            && response
                .headers()
                .get("content-version")
                .is_some_and(|value| value != "1")
        {
            return Err(upstream("Unsupported Swift registry version"));
        }
        let transform = conan_index
            || directory
            || kind == Kind::SwiftRelease
            || matches!(format, "npm" | "pub" | "nuget" | "composer" | "swift")
                && kind == Kind::Index;
        let max = if transform || matches!(format, "gems" | "conan") && kind == Kind::Index {
            INDEX
        } else {
            BODY
        };
        if response.content_length().is_some_and(|n| n > max) {
            return Err(upstream("Registry object too large"));
        }
        if transform {
            let mut raw = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|_| upstream("Incomplete registry index"))?
            {
                if (raw.len() + chunk.len()) as u64 > INDEX {
                    return Err(upstream("Registry index exceeds 16 MiB"));
                }
                crate::traffic::receive(chunk.len()).await;
                raw.extend_from_slice(&chunk);
            }
            let format = format.to_owned();
            let conan_path = conan_index.then(|| path.to_owned());
            let data = tokio::task::spawn_blocking(move || {
                let mut doc: Value = serde_json::from_slice(&raw)
                    .map_err(|_| upstream("Expected a JSON registry index"))?;
                if let Some(path) = conan_path {
                    conan::validate(&path, &doc)?;
                    return Ok(raw);
                }
                rewrite(&origin, &url, &base, &format, &mut doc)?;
                if kind == Kind::Page {
                    page(&doc, &base)
                } else {
                    serde_json::to_vec(&doc).map_err(internal)
                }
            })
            .await
            .map_err(internal)??;
            app.store.put(data.as_slice(), INDEX).await?
        } else {
            let reader = tokio_util::io::StreamReader::new(Box::pin(
                response
                    .bytes_stream()
                    .and_then(crate::traffic::received)
                    .map_err(io::Error::other),
            ));
            app.store.put(reader, max).await?
        }
    };
    Ok(Entry {
        path: path.to_owned(),
        sha256: blob.sha256,
        size: blob.size,
    })
}

/// Search responses are live. They do not become files in a checkpoint.
pub(crate) async fn search(
    app: &App,
    host: String,
    path: String,
    uri: &axum::http::Uri,
) -> ApiResult<axum::response::Response> {
    use axum::{Json, extract::Query, response::IntoResponse};
    use pkgpod_registry::search::{CARGO, NPM};
    #[derive(Default, serde::Deserialize)]
    #[serde(default)]
    struct Search {
        q: String,
        text: String,
        page: Option<usize>,
        per_page: Option<usize>,
        from: usize,
        size: Option<usize>,
    }
    let db = app.database.clone();
    let (mount, path) =
        tokio::task::spawn_blocking(move || db.registry_mount(&host, &path).map(|m| (m, path)))
            .await
            .map_err(internal)??;
    let input = mount.ok_or(Error::NotFound)?.input;
    crate::traffic::repository(input.name.clone());
    let prefix = guide::prefix(&input.config);
    let route = path.strip_prefix(&prefix).ok_or(Error::NotFound)?;
    let Query(params) =
        Query::<Search>::try_from_uri(uri).map_err(|_| crate::error::bad("Invalid pagination"))?;
    let remote = &app.remote;
    let mut url = remote.approved(&input.url)?;
    let (field, term) = match input.config.format.as_str() {
        "npm" if route == NPM => {
            url = url.join(NPM).map_err(internal)?;
            url.query_pairs_mut()
                .append_pair("from", &params.from.to_string())
                .append_pair("size", &params.size.unwrap_or(20).clamp(1, 250).to_string());
            ("text", params.text)
        }
        "cargo"
            if (prefix.is_empty() && route == "-/cargo/api/v1/crates")
                || (!prefix.is_empty() && route == CARGO) =>
        {
            if input.url == "https://index.crates.io/" {
                url = remote.approved("https://crates.io/")?;
            }
            let target = if url.path() == "/" && input.url != "https://index.crates.io/" {
                "-/cargo/api/v1/crates"
            } else {
                CARGO
            };
            url = url.join(target).map_err(internal)?;
            url.query_pairs_mut()
                .append_pair("page", &params.page.unwrap_or(1).max(1).to_string())
                .append_pair(
                    "per_page",
                    &params.per_page.unwrap_or(10).clamp(1, 100).to_string(),
                );
            ("q", params.q)
        }
        _ => return Err(Error::NotFound.into()),
    };
    if term.len() > 512 || term.split_whitespace().count() > 16 {
        return Err(crate::error::bad("Invalid search query"));
    }
    url.query_pairs_mut().append_pair(field, &term);
    let _permit = remote.requests.acquire().await.map_err(internal)?;
    let mut r = remote
        .client
        .get(url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|_| upstream("Search unavailable"))?;
    if !r.status().is_success() || r.content_length().is_some_and(|size| size > INDEX) {
        return Err(upstream("Registry search failed"));
    }
    let mut body = Vec::new();
    while let Some(chunk) = r
        .chunk()
        .await
        .map_err(|_| upstream("Incomplete search results"))?
    {
        if (body.len() + chunk.len()) as u64 > INDEX {
            return Err(upstream("Search results exceed 16 MiB"));
        }
        crate::traffic::receive(chunk.len()).await;
        body.extend_from_slice(&chunk);
    }
    tokio::task::spawn_blocking(move || {
        let doc: Value =
            serde_json::from_slice(&body).map_err(|_| upstream("Invalid search results"))?;
        let (rows, total) = if field == "text" {
            (&doc["objects"], &doc["total"])
        } else {
            (&doc["crates"], &doc["meta"]["total"])
        };
        if !rows.is_array() || !total.is_u64() {
            return Err(upstream("Incomplete search results"));
        }
        Ok(Json(doc).into_response())
    })
    .await
    .map_err(internal)?
}

pub(crate) async fn lookup(
    app: &App,
    host: String,
    path: String,
    json: bool,
    swift_query: Option<&str>,
    uri: &axum::http::Uri,
) -> ApiResult<(Entry, String)> {
    let db = app.database.clone();
    let (mount, mut path) =
        tokio::task::spawn_blocking(move || db.registry_mount(&host, &path).map(|m| (m, path)))
            .await
            .map_err(internal)??;
    let mount = mount.ok_or(Error::NotFound)?;
    crate::traffic::repository(mount.input.name.clone());
    let c = &mount.input.config;
    let name = c.format.clone();
    let prefix = guide::prefix(c);
    if name == "files" && (!valid_path(&path) || guide::check_mount(&path).is_err()) {
        return Err(Error::NotFound.into());
    }
    path = path
        .strip_prefix(&prefix)
        .ok_or(Error::NotFound)?
        .to_owned();
    if name == "pypi" && path.ends_with('/') {
        path.push_str(if json { "index.json" } else { "index.html" });
    }
    if name == "cran" {
        let mut hash = DefaultHasher::new();
        (mount.id, &path).hash(&mut hash);
        let locks = &app.remote.locks;
        let _guard = locks[hash.finish() as usize % locks.len()].lock().await;
        return super::archive::cran::lookup(app, &mount, &path)
            .await
            .map(|file| (file, name));
    }
    if name == "galaxy" && (path.is_empty() || path.ends_with('/')) {
        path.push_str("index.html");
    }
    if name == "swift" {
        path = swift::canonical(&path, swift_query)?;
    }
    let kind = classify(&name, &path).ok_or(Error::NotFound)?;
    // Resolve the immutable release before locking the ZIP. Both cache paths
    // may hash to the same fill lock.
    let expected = if name == "swift"
        && let Some(release) = path.strip_suffix(".zip")
    {
        let metadata = cached(
            app,
            &mount,
            release.to_owned(),
            Kind::SwiftRelease,
            None,
            uri,
        )
        .await?;
        Some(metadata)
    } else {
        None
    };
    let file = cached(app, &mount, path, kind, expected, uri).await?;
    Ok((file, name))
}

async fn cached(
    app: &App,
    mount: &RegistryMount,
    path: String,
    kind: Kind,
    expected: Option<Entry>,
    uri: &axum::http::Uri,
) -> ApiResult<Entry> {
    let (cache_path, query) =
        if mount.input.config.format == "conan" && kind == Kind::Index && path.ends_with("/search")
        {
            conan::search(&path, uri)?
        } else {
            (path.clone(), Vec::new())
        };
    let id = mount.id;
    let remote: &Remote = &app.remote;
    let mut hash = DefaultHasher::new();
    (id, &cache_path).hash(&mut hash);
    let _guard = remote.locks[hash.finish() as usize % remote.locks.len()]
        .lock()
        .await;
    let name = mount.input.config.format.as_str();
    if name == "terraform" && path.starts_with("v1/modules/") && path.ends_with("/download") {
        return terraform::module(app, mount, &path).await;
    }
    let db = app.database.clone();
    let key = cache_path.clone();
    let cached = tokio::task::spawn_blocking(move || db.cached_package(id, &key))
        .await
        .map_err(internal)??;
    if let Some(hit) = cached.as_ref().filter(|x| x.fresh) {
        return Ok(hit.file.clone());
    }
    let result = if name == "files" {
        super::directory::proxy(app, mount, &path, cached.is_some()).await
    } else if name == "terraform" {
        terraform::fetch(app, mount, &path, kind).await
    } else {
        fetch(app, mount, &path, kind, &query).await
    };
    let mut file = match result {
        Ok(file) => file,
        Err(e) if e.0 == StatusCode::BAD_GATEWAY && cached.is_some() => {
            return Ok(cached.unwrap().file);
        }
        Err(e) => return Err(e),
    };
    if let Some(release) = expected {
        swift::check(app, release, &file).await?;
    }
    file.path = cache_path;
    if name == "terraform" && kind == Kind::Object {
        // Provider ZIP, signed checksums and local descriptor commit together.
        return Ok(file);
    }
    let db = app.database.clone();
    let file = tokio::task::spawn_blocking(move || {
        db.cache_package(id, &file, kind.mutable()).map(|_| file)
    })
    .await
    .map_err(internal)??;
    Ok(file)
}
