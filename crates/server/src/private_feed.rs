// SPDX-License-Identifier: AGPL-3.0-only
//! Authenticated, read-only registries projected from a Files snapshot.
//! Publishing and permissions remain ordinary Files operations.
use super::{
    App, auth, distribution,
    error::{ApiResult, bad, internal},
    files,
    transfer::{INDEX_BYTES, INDEX_FILES},
};
use axum::{
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header, uri::Authority},
    response::{IntoResponse, Response},
};
use pkgpod_model::{self as m, Entry, Error};
use pkgpod_registry::{Artifact, Index, search::NPM};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};
use tokio::io::AsyncReadExt;

pub(super) async fn read(
    State(app): State<App>,
    Path((repo, format, path)): Path<(String, String, String)>,
    req: Request,
) -> Response {
    let mut response = respond(&app, repo, format, path, req)
        .await
        .unwrap_or_else(IntoResponse::into_response);
    if response.status() == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"pkgpod\""),
        );
    }
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    response
}

// Select a directory before opening any blobs. Only npm search spans
// multiple packages. A Maven checksum reads the same inputs as its file.
fn selection(format: &str, path: &str) -> ApiResult<(String, Option<String>)> {
    if format == "npm" {
        let name = match path {
            NPM => return Ok(("private/npm".into(), None)),
            "-/ping" => return Ok(("private/npm/-".into(), None)),
            _ if path.starts_with("-/package/") => path
                .strip_prefix("-/package/")
                .and_then(|p| p.strip_suffix("/dist-tags"))
                .ok_or(Error::NotFound)?,
            _ => {
                let start = if path.starts_with('@') {
                    path.find('/').ok_or(Error::NotFound)? + 1
                } else {
                    0
                };
                &path[..path[start..]
                    .find('/')
                    .map_or(path.len(), |end| start + end)]
            }
        };
        return Ok((
            m::package_prefix("npm", name).map_err(|_| Error::NotFound)?,
            None,
        ));
    }
    if format != "maven" {
        return Err(Error::NotFound.into());
    }
    let raw = [".sha1", ".sha256", ".sha512", ".md5"]
        .iter()
        .find_map(|suffix| path.strip_suffix(*suffix))
        .unwrap_or(path);
    let (dir, file) = raw.rsplit_once('/').ok_or(Error::NotFound)?;
    let metadata = file == "maven-metadata.xml";
    let (coordinate, version) = if metadata && !dir.ends_with("-SNAPSHOT") {
        (dir, None)
    } else {
        let (coordinate, version) = dir.rsplit_once('/').ok_or(Error::NotFound)?;
        (coordinate, Some(version))
    };
    let (group, artifact) = coordinate.rsplit_once('/').ok_or(Error::NotFound)?;
    if group.contains('.') || artifact == "@" {
        return Err(Error::NotFound.into());
    }
    let prefix =
        m::package_prefix("maven", &group.replace('/', ".")).map_err(|_| Error::NotFound)?;
    let mut directory = format!("{prefix}/{artifact}");
    if let Some(v) = version {
        directory.push('/');
        directory.push_str(v);
    }
    Ok((directory, (!metadata).then(|| raw.to_owned())))
}

fn npm_source(path: &str) -> bool {
    let Some((directory, file)) = path.rsplit_once('/') else {
        return false;
    };
    let Some(name) = directory.strip_prefix("private/npm/") else {
        return false;
    };
    (file.ends_with(".tgz") || file.ends_with(".tar.gz"))
        && (!name.starts_with('@') || name.contains('/'))
        && m::package_prefix("npm", name).is_ok_and(|prefix| prefix == directory)
}

fn origin(headers: &HeaderMap, uri: &Uri) -> ApiResult<Authority> {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| uri.authority().map(Authority::as_str))
        .ok_or_else(|| bad("Expected a host"))?;
    let authority = host.parse::<Authority>().map_err(|_| bad("Invalid host"))?;
    if authority.host().is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"[]:.-".contains(&b))
        || (host != authority.host() && authority.port_u16().is_none())
    {
        return Err(bad("Invalid host or port"));
    }
    Ok(authority)
}

async fn respond(
    app: &App,
    repo: String,
    format: String,
    path: String,
    req: Request,
) -> ApiResult<Response> {
    let db = app.database.scoped(auth::protocol_actor(app, &req)?);
    let (parts, _) = req.into_parts();
    let path = path.trim_end_matches('/');
    if !m::valid_repo(&repo) || !m::valid_path(path) {
        return Err(Error::NotFound.into());
    }
    let (directory, exact) = selection(&format, path)?;
    let base = format!(
        "{}://{}/_packages/{repo}/{format}/",
        app.scheme,
        origin(&parts.headers, &parts.uri)?
    );
    let (mut snapshot, updated) =
        tokio::task::spawn_blocking(move || db.hosted_snapshot(&repo, &directory, INDEX_FILES))
            .await
            .map_err(internal)??;
    if format == "npm" {
        snapshot
            .files
            .retain(|e| path != "-/ping" && npm_source(&e.path));
    } else {
        for entry in &mut snapshot.files {
            let raw = entry
                .path
                .strip_prefix("private/maven/")
                .ok_or(Error::NotFound)?;
            entry.path = raw.replacen("/@/", "/", 1);
        }
        if let Some(exact) = exact {
            snapshot.files.retain(|e| e.path == exact);
        }
    }
    if snapshot.files.is_empty() && !(format == "npm" && matches!(path, NPM | "-/ping")) {
        return Err(Error::NotFound.into());
    }
    let key = Key {
        base,
        updated,
        entries: snapshot.files,
    };
    let index = index(app, &format, &key).await?;
    if format == "npm" && path == NPM {
        return tokio::task::spawn_blocking(move || {
            let raw = index.assets.get(NPM).ok_or(Error::NotFound)?;
            distribution::npm_results(raw, &parts.uri)
        })
        .await
        .map_err(internal)?;
    }
    if let Some(data) = index.assets.get(path) {
        let mime = if format == "npm" {
            "application/json"
        } else if path.ends_with(".xml") {
            "application/xml"
        } else {
            "text/plain"
        };
        return Ok(([(header::CONTENT_TYPE, mime)], data.clone()).into_response());
    }
    let source = if format == "npm" {
        index.aliases.get(path).ok_or(Error::NotFound)?.as_str()
    } else {
        path
    };
    let file = key
        .entries
        .into_iter()
        .find(|e| e.path == source)
        .ok_or(Error::NotFound)?;
    files::send(&app.store, &app.remote, file, &parts.headers).await
}

// Only derived indexes are cached. Every request obtains a fresh authorized
// snapshot and compares the exact paths, digests and sizes before reuse.
#[derive(Clone, PartialEq)]
struct Key {
    base: String,
    updated: i64,
    entries: Vec<Entry>,
}
struct Cached {
    key: Key,
    index: Arc<Index>,
    bytes: usize,
}
#[derive(Default)]
pub(super) struct Cache(Mutex<VecDeque<Cached>>);

impl Cache {
    fn lookup(&self, key: &Key) -> Option<Arc<Index>> {
        self.0
            .lock()
            .ok()?
            .iter()
            .find(|item| item.key == *key)
            .map(|item| item.index.clone())
    }

    fn remember(&self, key: Key, index: &Arc<Index>, bytes: usize) {
        const LIMIT: usize = 16 << 20;
        if bytes > LIMIT {
            return;
        }
        let Ok(mut items) = self.0.lock() else { return };
        while items.len() >= 16 || items.iter().map(|i| i.bytes).sum::<usize>() + bytes > LIMIT {
            items.pop_front();
        }
        items.push_back(Cached {
            key,
            index: index.clone(),
            bytes,
        });
    }
}

async fn index(app: &App, format: &str, key: &Key) -> ApiResult<Arc<Index>> {
    if let Some(index) = app.feeds.lookup(key) {
        return Ok(index);
    }
    let permit = app
        .compiling
        .clone()
        .acquire_owned()
        .await
        .map_err(internal)?;
    if let Some(index) = app.feeds.lookup(key) {
        return Ok(index);
    }
    let mut remaining = INDEX_BYTES as u64;
    for entry in &key.entries {
        remaining = remaining
            .checked_sub(entry.size)
            .ok_or_else(|| bad("Registry input exceeds 128 MiB"))?;
    }
    let mut inputs = Vec::with_capacity(key.entries.len());
    for entry in &key.entries {
        let mut data = Vec::with_capacity(entry.size as usize);
        app.store
            .read(&entry.sha256, entry.size, None)
            .await?
            .reader
            .take(entry.size + 1)
            .read_to_end(&mut data)
            .await
            .map_err(internal)?;
        inputs.push(Artifact {
            entry: entry.clone(),
            data,
        });
    }
    let npm = format == "npm";
    let cache = app.feeds.clone();
    let identity = key.clone();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        for file in &inputs {
            if file.data.len() as u64 != file.entry.size
                || hex::encode(Sha256::digest(&file.data)) != file.entry.sha256
            {
                return Err(internal("Stored package does not match its digest"));
            }
        }
        let index = if npm {
            let index = pkgpod_registry::build("npm", &identity.base, &inputs).map_err(bad)?;
            // The canonical tarball alias contains the name taken from
            // package.json. Never derive that name from a user filename.
            if index.aliases.len() != inputs.len()
                || index.aliases.iter().any(|(route, source)| {
                    let Some((name, _)) = route.rsplit_once("/-/") else {
                        return true;
                    };
                    let Ok(expected) = m::package_prefix("npm", name) else {
                        return true;
                    };
                    source
                        .rsplit_once('/')
                        .is_none_or(|(parent, _)| parent != expected)
                })
            {
                return Err(bad("npm package name does not match its Files directory"));
            }
            index
        } else {
            let time =
                time::OffsetDateTime::from_unix_timestamp(identity.updated).map_err(internal)?;
            pkgpod_registry::maven::build_at(&inputs, time).map_err(bad)?
        };
        let bytes = index
            .assets
            .iter()
            .map(|(k, v)| k.len() + v.len() + 96)
            .sum::<usize>()
            + index
                .aliases
                .iter()
                .map(|(k, v)| k.len() + v.len() + 96)
                .sum::<usize>();
        if bytes > INDEX_BYTES || index.assets.len() + index.aliases.len() > 100_000 {
            return Err(bad("Generated registry exceeds index limits"));
        }
        let size = bytes
            + identity.base.len()
            + identity
                .entries
                .iter()
                .map(|e| e.path.len() + e.sha256.len() + 96)
                .sum::<usize>();
        let index = Arc::new(index);
        cache.remember(identity, &index, size);
        Ok(index)
    })
    .await
    .map_err(internal)?
}
